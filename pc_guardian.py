# -*- coding: utf-8 -*-
"""
PC Guardian — vigilancia de red local, diagnóstico, arranque y limpieza (Windows).
Todo es local: no envía datos a ningún servidor. Solo escanea TU red privada.
"""
import os, re, json, time, glob, socket, hashlib, platform, ipaddress, subprocess
import threading, queue, tempfile, ctypes, shutil, webbrowser
from concurrent.futures import ThreadPoolExecutor
import tkinter as tk
from tkinter import ttk, messagebox, filedialog
from tkinter.scrolledtext import ScrolledText
import psutil
try:
    import winreg
except ImportError:
    winreg = None
try:
    from send2trash import send2trash
except ImportError:
    send2trash = None

IS_WIN = os.name == "nt"
NOWIN = 0x08000000 if IS_WIN else 0
APPDIR = os.path.join(os.environ.get("APPDATA", os.path.expanduser("~")), "PCGuardian")
STATE = os.path.join(APPDIR, "state.json")


# ───────────────────────── utilidades ─────────────────────────
def run(cmd, timeout=20):
    try:
        r = subprocess.run(cmd, capture_output=True, text=True, errors="replace",
                           timeout=timeout, creationflags=NOWIN)
        return (r.stdout or "") + (r.stderr or "")
    except Exception:
        return ""


def human(n):
    n = float(n)
    for u in ("B", "KB", "MB", "GB", "TB"):
        if n < 1024 or u == "TB":
            return f"{n:.0f} {u}" if u == "B" else f"{n:.1f} {u}"
        n /= 1024


def is_admin():
    try:
        return bool(ctypes.windll.shell32.IsUserAnAdmin())
    except Exception:
        return False


def load_state():
    try:
        with open(STATE, "r", encoding="utf-8") as f:
            return json.load(f)
    except Exception:
        return {}


def save_state(st):
    try:
        os.makedirs(APPDIR, exist_ok=True)
        with open(STATE, "w", encoding="utf-8") as f:
            json.dump(st, f, indent=1)
    except Exception:
        pass


def reparse(path):
    """True si es enlace/junction (no los seguimos para no borrar fuera de la carpeta)."""
    try:
        return bool(getattr(os.lstat(path), "st_file_attributes", 0) & 0x400)
    except OSError:
        return False


# ───────────────────────── RED ─────────────────────────
PORTS = {21: "FTP", 22: "SSH", 23: "Telnet", 80: "HTTP", 135: "RPC", 139: "NetBIOS", 443: "HTTPS",
         445: "SMB", 3389: "RDP", 5900: "VNC", 7547: "TR-069", 8080: "HTTP-alt", 8291: "Winbox", 9100: "Impresora"}
RISKY = {23: "ALTA", 21: "MEDIA", 3389: "MEDIA", 5900: "MEDIA", 7547: "MEDIA", 8291: "MEDIA",
         445: "INFO", 135: "INFO", 139: "INFO"}
BAD_REMOTE_PORTS = {4444, 31337, 1337, 12345, 54321, 6667, 6697}
SUSP_DIRS = ("\\temp\\", "\\appdata\\local\\temp", "\\downloads\\", "\\users\\public\\")


def local_net():
    s = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
    try:
        s.connect(("8.8.8.8", 80))   # no envía nada, solo elige la interfaz
        ip = s.getsockname()[0]
    finally:
        s.close()
    mask, mac = "255.255.255.0", ""
    for addrs in psutil.net_if_addrs().values():
        if any(a.family == socket.AF_INET and a.address == ip for a in addrs):
            for a in addrs:
                if a.family == socket.AF_INET and a.address == ip and a.netmask:
                    mask = a.netmask
                if a.family == psutil.AF_LINK:
                    mac = a.address.lower().replace(":", "-")
    net = ipaddress.ip_network(f"{ip}/{mask}", strict=False)
    if net.prefixlen < 22:
        net = ipaddress.ip_network(f"{ip}/24", strict=False)
    return ip, net, mac


def gateway():
    out = run(["route", "print", "-4", "0.0.0.0"])
    m = re.search(r"^\s*0\.0\.0\.0\s+0\.0\.0\.0\s+(\d+\.\d+\.\d+\.\d+)", out, re.M)
    return m.group(1) if m else None


def ping(ip):
    try:
        return subprocess.run(["ping", "-n", "1", "-w", "500", ip], capture_output=True,
                              creationflags=NOWIN, timeout=5).returncode == 0
    except Exception:
        return False


def arp_table(net):
    out = run(["arp", "-a"])
    res = {}
    for ip, mac in re.findall(r"(\d+\.\d+\.\d+\.\d+)\s+([0-9a-fA-F]{2}(?:[-:][0-9a-fA-F]{2}){5})", out):
        mac = mac.lower().replace(":", "-")
        try:
            a = ipaddress.ip_address(ip)
        except ValueError:
            continue
        if a not in net or a == net.broadcast_address or a.is_multicast:
            continue
        if mac.startswith("ff-ff") or mac.startswith("01-00-5e"):
            continue
        res[ip] = mac
    return res


def open_ports(ip, timeout=0.5):
    def chk(p):
        s = socket.socket()
        s.settimeout(timeout)
        try:
            return p if s.connect_ex((ip, p)) == 0 else None
        except OSError:
            return None
        finally:
            s.close()
    with ThreadPoolExecutor(16) as ex:
        return sorted(p for p in ex.map(chk, list(PORTS)) if p)


def hostname(ip):
    try:
        return socket.gethostbyaddr(ip)[0]
    except Exception:
        return ""


def scan_network(progress, with_ports):
    ip, net, my_mac = local_net()
    if not net.is_private:
        raise RuntimeError("La red detectada no es privada. El escaneo se limita a redes locales.")
    hosts = [str(h) for h in net.hosts()]
    progress(f"Barriendo {net} ({len(hosts)} direcciones)…")
    with ThreadPoolExecutor(64) as ex:
        list(ex.map(ping, hosts))
    table = arp_table(net)
    if my_mac:
        table[ip] = my_mac
    gw = gateway()
    st = load_state()
    known = st.get("devices", {})
    first = not known
    F, devs = [], []
    progress("Identificando equipos…")
    ips = sorted(table, key=lambda x: ipaddress.ip_address(x))
    with ThreadPoolExecutor(16) as ex:
        names = list(ex.map(hostname, ips))
    for i, a in enumerate(ips):
        ports = []
        if with_ports:
            progress(f"Revisando puertos de {a} ({i + 1}/{len(ips)})…")
            ports = open_ports(a)
        flag = []
        if a == ip:
            flag.append("Esta PC")
        if a == gw:
            flag.append("Router")
        if table[a] not in known and not first and a != ip:
            flag.append("NUEVO")
            F.append(("MEDIA", f"Equipo nuevo desde el último escaneo: {a} ({table[a]}) {names[i]}"))
        devs.append(dict(ip=a, mac=table[a], name=names[i], ports=ports, flag=" · ".join(flag)))
        for p in ports:
            lvl = RISKY.get(p)
            if lvl:
                F.append((lvl, f"{a}: puerto {p} ({PORTS[p]}) abierto."
                               + (" Telnet no está cifrado; ciérralo si no lo usas." if p == 23 else "")))
    by_mac = {}
    for d in devs:
        by_mac.setdefault(d["mac"], []).append(d["ip"])
    for mac, l in by_mac.items():
        if len(l) > 1:
            lvl = "ALTA" if gw in l else "MEDIA"
            F.append((lvl, f"La MAC {mac} responde por varias IP ({', '.join(l)}). Si incluye el router puede ser "
                           f"ARP spoofing (alguien interceptando tu tráfico); si no, puede ser un equipo con varias IP."))
    gw_mac = table.get(gw) if gw else None
    prev = st.get("gw_mac")
    if gw_mac and prev and prev != gw_mac:
        F.append(("ALTA", f"La MAC del router cambió ({prev} → {gw_mac}). Puede ser un cambio de router "
                          f"legítimo o un ataque de intermediario (MITM)."))
    if first:
        F.append(("INFO", "Primer escaneo: se guardó la lista actual como referencia. "
                          "En los próximos escaneos se avisará de equipos nuevos."))
    for d in devs:
        known[d["mac"]] = dict(ip=d["ip"], name=d["name"], seen=time.strftime("%Y-%m-%d %H:%M"))
    st["devices"] = known
    if gw_mac:
        st["gw_mac"] = gw_mac
    save_state(st)
    if not any(l in ("ALTA", "MEDIA") for l, _ in F):
        F.append(("OK", "No se detectaron señales claras de ataque en la red local."))
    return dict(devices=devs, findings=F, net=str(net), gw=gw)


def security_check(progress):
    F = []
    # Conexiones activas
    progress("Analizando conexiones activas…")
    ext = []
    try:
        conns = psutil.net_connections(kind="inet")
    except Exception:
        conns = []
        F.append(("INFO", "No se pudieron leer las conexiones (ejecuta como administrador)."))
    seen_listen = set()
    for c in conns:
        name, exe = "?", ""
        if c.pid:
            try:
                pr = psutil.Process(c.pid)
                name, exe = pr.name(), (pr.exe() or "")
            except Exception:
                pass
        if c.status == "LISTEN" and c.laddr and c.laddr.ip in ("0.0.0.0", "::"):
            lvl = {23: "ALTA", 21: "MEDIA", 3389: "MEDIA", 5900: "MEDIA", 445: "INFO", 135: "INFO", 139: "INFO"}.get(c.laddr.port)
            if lvl and c.laddr.port not in seen_listen:
                seen_listen.add(c.laddr.port)
                F.append((lvl, f"Tu PC escucha en el puerto {c.laddr.port} ({PORTS.get(c.laddr.port, '')}) para toda la red [{name}]."))
        if c.status == "ESTABLISHED" and c.raddr:
            try:
                r = ipaddress.ip_address(c.raddr.ip)
            except ValueError:
                continue
            if r.is_private or r.is_loopback or r.is_link_local:
                continue
            alert = ""
            if c.raddr.port in BAD_REMOTE_PORTS:
                alert = "puerto típico de backdoor/IRC"
                F.append(("MEDIA", f"{name} (PID {c.pid}) conectado a {c.raddr.ip}:{c.raddr.port} — {alert}."))
            if exe and any(s in exe.lower() for s in SUSP_DIRS):
                alert = "ejecutable en carpeta temporal/descargas"
                F.append(("MEDIA", f"{name} (PID {c.pid}) se ejecuta desde {exe} y tiene conexión externa a {c.raddr.ip}:{c.raddr.port}."))
            ext.append((name, c.pid, f"{c.raddr.ip}:{c.raddr.port}", alert))
    F.append(("INFO", f"Conexiones externas activas: {len(ext)}"))
    for name, pid, rem, alert in sorted(ext)[:40]:
        F.append(("INFO", f"   {name:<24} PID {pid!s:<6} → {rem} {('⚠ ' + alert) if alert else ''}"))
    # Tráfico (posible filtración masiva)
    progress("Midiendo tráfico 3 segundos…")
    a = psutil.net_io_counters()
    time.sleep(3)
    b = psutil.net_io_counters()
    up, down = (b.bytes_sent - a.bytes_sent) / 3, (b.bytes_recv - a.bytes_recv) / 3
    F.append(("INFO", f"Tráfico ahora: subida {human(up)}/s · bajada {human(down)}/s"))
    if up > 10 * 1024 * 1024:
        F.append(("MEDIA", "Subida de datos muy alta ahora mismo. Si no estás subiendo archivos, revisa qué proceso lo causa."))
    # Configuración
    progress("Revisando configuración de seguridad…")
    fw = run(["netsh", "advfirewall", "show", "allprofiles", "state"])
    if fw.strip():
        if re.search(r"\b(OFF|DESACTIVAD[OA])\b", fw, re.I):
            F.append(("ALTA", "El Firewall de Windows está DESACTIVADO en algún perfil."))
        else:
            F.append(("OK", "Firewall de Windows activo."))
    d = run(["powershell", "-NoProfile", "-Command", "(Get-MpComputerStatus).RealTimeProtectionEnabled"]).strip().lower()
    if d == "false":
        F.append(("ALTA", "La protección en tiempo real de Windows Defender está desactivada."))
    elif d == "true":
        F.append(("OK", "Protección en tiempo real de Defender activa."))
    try:
        hp = os.path.join(os.environ.get("SystemRoot", r"C:\Windows"), "System32", "drivers", "etc", "hosts")
        lines = [l.strip() for l in open(hp, encoding="utf-8", errors="replace")
                 if l.strip() and not l.strip().startswith("#")]
        lines = [l for l in lines if not re.match(r"^(127\.0\.0\.1|::1)\s+localhost$", l, re.I)]
        if lines:
            F.append(("MEDIA", f"El archivo hosts tiene {len(lines)} entrada(s) personalizada(s) (pueden redirigir webs): " + " | ".join(lines[:5])))
        else:
            F.append(("OK", "Archivo hosts limpio."))
    except Exception:
        pass
    if winreg:
        try:
            with winreg.OpenKey(winreg.HKEY_CURRENT_USER, r"Software\Microsoft\Windows\CurrentVersion\Internet Settings") as k:
                def g(n):
                    try:
                        return winreg.QueryValueEx(k, n)[0]
                    except OSError:
                        return None
                if g("ProxyEnable") == 1 or g("AutoConfigURL"):
                    F.append(("MEDIA", f"Hay un proxy configurado ({g('ProxyServer') or g('AutoConfigURL')}). Si no lo pusiste tú, puede interceptar tu tráfico."))
        except OSError:
            pass
        try:
            with winreg.OpenKey(winreg.HKEY_LOCAL_MACHINE, r"SYSTEM\CurrentControlSet\Control\Terminal Server") as k:
                if winreg.QueryValueEx(k, "fDenyTSConnections")[0] == 0:
                    F.append(("MEDIA", "Escritorio Remoto (RDP) está habilitado. Desactívalo si no lo usas."))
        except OSError:
            pass
    dns = run(["powershell", "-NoProfile", "-Command",
               "(Get-DnsClientServerAddress -AddressFamily IPv4).ServerAddresses -join ', '"]).strip()
    if dns:
        F.append(("INFO", f"Servidores DNS en uso: {dns} (si no los reconoces, compruébalos con tu proveedor)."))
    return F


# ───────────────────────── DIAGNÓSTICO ─────────────────────────
def startup_entries():
    ents = []
    if not winreg:
        return ents
    RUN = r"Software\Microsoft\Windows\CurrentVersion\Run"
    APP = r"Software\Microsoft\Windows\CurrentVersion\Explorer\StartupApproved"
    H, L = winreg.HKEY_CURRENT_USER, winreg.HKEY_LOCAL_MACHINE

    def state(hive, apath, name):
        try:
            with winreg.OpenKey(hive, apath) as k:
                v = winreg.QueryValueEx(k, name)[0]
                return not (v and (v[0] & 1))
        except OSError:
            return True

    for hive, sub, ap, origin in [(H, RUN, APP + r"\Run", "Usuario"), (L, RUN, APP + r"\Run", "Sistema"),
                                  (L, r"Software\WOW6432Node\Microsoft\Windows\CurrentVersion\Run", APP + r"\Run32", "Sistema (32 bits)")]:
        try:
            with winreg.OpenKey(hive, sub) as k:
                i = 0
                while True:
                    try:
                        n, v, _ = winreg.EnumValue(k, i)
                    except OSError:
                        break
                    ents.append(dict(name=n, cmd=str(v), origin=origin, hive=hive, apath=ap, key=n, enabled=state(hive, ap, n)))
                    i += 1
        except OSError:
            pass
    for folder, hive, origin in [(os.path.join(os.environ.get("APPDATA", ""), r"Microsoft\Windows\Start Menu\Programs\Startup"), H, "Carpeta Inicio (usuario)"),
                                 (os.path.join(os.environ.get("ProgramData", ""), r"Microsoft\Windows\Start Menu\Programs\StartUp"), L, "Carpeta Inicio (todos)")]:
        try:
            for f in os.listdir(folder):
                if f.lower() == "desktop.ini":
                    continue
                ap = APP + r"\StartupFolder"
                ents.append(dict(name=f, cmd=os.path.join(folder, f), origin=origin, hive=hive, apath=ap, key=f, enabled=state(hive, ap, f)))
        except OSError:
            pass
    return ents


def set_startup(ent, enabled):
    with winreg.CreateKey(ent["hive"], ent["apath"]) as k:
        winreg.SetValueEx(k, ent["key"], 0, winreg.REG_BINARY, bytes([2 if enabled else 3]) + bytes(11))


def diagnose(progress):
    L, score, tips = [], 100, []
    progress("Recopilando datos del sistema…")
    L.append(f"Sistema: {platform.system()} {platform.release()} ({platform.version()})")
    L.append(f"Procesador: {platform.processor()}  ·  {psutil.cpu_count(logical=False)} núcleos / {psutil.cpu_count()} hilos")
    procs = []
    for p in psutil.process_iter():
        try:
            p.cpu_percent(None)
            procs.append(p)
        except Exception:
            pass
    time.sleep(1.0)
    cpu = psutil.cpu_percent()
    L.append(f"Uso de CPU: {cpu:.0f}%")
    if cpu > 85:
        score -= 10
        tips.append("CPU muy alta: cierra programas pesados o revisa procesos sospechosos.")
    vm, sw = psutil.virtual_memory(), psutil.swap_memory()
    L.append(f"RAM: {human(vm.used)} de {human(vm.total)} ({vm.percent:.0f}%)  ·  Archivo de paginación: {sw.percent:.0f}%")
    if vm.percent > 85:
        score -= 15
        tips.append("RAM casi llena: cierra apps, reduce programas de arranque o amplía la memoria.")
    elif vm.percent > 70:
        score -= 5
    up = time.time() - psutil.boot_time()
    days = up / 86400
    L.append(f"Tiempo encendido: {days:.1f} días")
    if days > 14:
        score -= 10
        tips.append("Llevas más de 14 días sin reiniciar: reinicia para aplicar actualizaciones y liberar memoria.")
    L.append("")
    L.append("Discos:")
    for part in psutil.disk_partitions(all=False):
        if "cdrom" in part.opts.lower() or not part.fstype:
            continue
        try:
            u = psutil.disk_usage(part.mountpoint)
        except Exception:
            continue
        L.append(f"  {part.device:<6} {human(u.used)} de {human(u.total)} usados ({u.percent:.0f}%)")
        if u.percent > 90:
            score -= 15
            tips.append(f"El disco {part.device} está casi lleno: usa la pestaña Limpieza.")
        elif u.percent > 80:
            score -= 5
    try:
        b = psutil.sensors_battery()
        if b:
            L.append(f"\nBatería: {b.percent:.0f}% {'(cargando)' if b.power_plugged else ''}")
    except Exception:
        pass
    rows = []
    for p in procs:
        try:
            rows.append((p.name(), p.cpu_percent(None), p.memory_info().rss))
        except Exception:
            pass
    L.append("")
    L.append("Top 8 por memoria:")
    for n, c, m in sorted(rows, key=lambda r: -r[2])[:8]:
        L.append(f"  {n:<32} {human(m):>10}")
    L.append("Top 5 por CPU:")
    for n, c, m in sorted(rows, key=lambda r: -r[1])[:5]:
        L.append(f"  {n:<32} {c:>6.1f}%")
    n_start = sum(1 for e in startup_entries() if e["enabled"])
    L.append(f"\nProgramas que inician con Windows: {n_start}")
    if n_start > 15:
        score -= 10
        tips.append("Muchos programas de arranque: desactiva los que no necesites en la pestaña Arranque.")
    elif n_start > 8:
        score -= 4
    return L, max(score, 0), tips


# ───────────────────────── LIMPIEZA ─────────────────────────
def junk_categories():
    e = os.environ
    local = e.get("LOCALAPPDATA", "")
    win = e.get("SystemRoot", r"C:\Windows")
    pd = e.get("ProgramData", r"C:\ProgramData")
    ch = os.path.join(local, "Google", "Chrome", "User Data", "*")
    ed = os.path.join(local, "Microsoft", "Edge", "User Data", "*")
    return {
        "Archivos temporales del usuario": [tempfile.gettempdir()],
        "Archivos temporales de Windows": [os.path.join(win, "Temp")],
        "Caché de Chrome": [os.path.join(ch, d) for d in ("Cache", "Code Cache", "GPUCache")],
        "Caché de Edge": [os.path.join(ed, d) for d in ("Cache", "Code Cache", "GPUCache")],
        "Caché de Firefox": [os.path.join(local, "Mozilla", "Firefox", "Profiles", "*", "cache2")],
        "Caché de miniaturas": [os.path.join(local, "Microsoft", "Windows", "Explorer", "thumbcache_*.db")],
        "Informes de errores y volcados": [os.path.join(local, "CrashDumps"),
                                           os.path.join(pd, "Microsoft", "Windows", "WER", "ReportQueue"),
                                           os.path.join(win, "Minidump")],
    }


def walk_files(root):
    for dp, dn, fn in os.walk(root):
        dn[:] = [d for d in dn if not reparse(os.path.join(dp, d))]
        for f in fn:
            p = os.path.join(dp, f)
            if not os.path.islink(p):
                yield p


def scan_junk(progress):
    res = {}
    for cat, pats in junk_categories().items():
        progress(f"Analizando: {cat}…")
        files, roots, size = [], [], 0
        for pat in pats:
            for path in glob.glob(pat):
                if os.path.isfile(path):
                    cand = [path]
                elif os.path.isdir(path) and not reparse(path):
                    roots.append(path)
                    cand = walk_files(path)
                else:
                    continue
                for f in cand:
                    try:
                        size += os.path.getsize(f)
                        files.append(f)
                    except OSError:
                        pass
        res[cat] = dict(files=files, roots=roots, size=size)
    return res


def delete_junk(items, progress):
    n = freed = 0
    for cat, info in items:
        progress(f"Limpiando: {cat}…")
        for f in info["files"]:
            try:
                s = os.path.getsize(f)
                os.remove(f)
                n += 1
                freed += s
            except OSError:
                pass  # en uso o sin permiso: se omite
        for root in info["roots"]:
            for dp, dn, fn in os.walk(root, topdown=False):
                if dp == root or reparse(dp):
                    continue
                try:
                    os.rmdir(dp)
                except OSError:
                    pass
    return n, freed


def hash_file(path, limit=None):
    h = hashlib.sha1()
    try:
        with open(path, "rb") as f:
            if limit:
                h.update(f.read(limit))
            else:
                for chunk in iter(lambda: f.read(1 << 20), b""):
                    h.update(chunk)
        return h.hexdigest()
    except OSError:
        return None


def mtime(p):
    try:
        return os.path.getmtime(p)
    except OSError:
        return 0


def unsafe_folder(p):
    p = os.path.abspath(p).lower().rstrip("\\/")
    if len(p) <= 3:
        return True
    for k in ("SystemRoot", "ProgramFiles", "ProgramFiles(x86)"):
        v = os.environ.get(k)
        if v and p.startswith(v.lower()):
            return True
    return False


def find_duplicates(folder, min_kb, progress):
    by_size, count = {}, 0
    for dp, dn, fn in os.walk(folder):
        dn[:] = [d for d in dn if not d.startswith(".") and not reparse(os.path.join(dp, d))]
        for f in fn:
            p = os.path.join(dp, f)
            try:
                if os.path.islink(p):
                    continue
                s = os.path.getsize(p)
            except OSError:
                continue
            if s >= min_kb * 1024:
                by_size.setdefault(s, []).append(p)
            count += 1
            if count % 500 == 0:
                progress(f"Revisando… {count} archivos")
    groups = []
    for s, paths in by_size.items():
        if len(paths) < 2:
            continue
        quick = {}
        for p in paths:
            h = hash_file(p, 65536)
            if h:
                quick.setdefault(h, []).append(p)
        for ps in quick.values():
            if len(ps) < 2:
                continue
            full = {}
            for p in ps:
                h = hash_file(p)
                if h:
                    full.setdefault(h, []).append(p)
            for g in full.values():
                if len(g) > 1:
                    groups.append((s, sorted(g, key=mtime)))
    groups.sort(key=lambda g: -g[0] * len(g[1]))
    return groups


def trim_ram():
    if not IS_WIN:
        return 0
    k32, psapi = ctypes.windll.kernel32, ctypes.windll.psapi
    n = 0
    for p in psutil.process_iter():
        try:
            h = k32.OpenProcess(0x0100 | 0x0400, False, p.pid)
            if h:
                if psapi.EmptyWorkingSet(h):
                    n += 1
                k32.CloseHandle(h)
        except Exception:
            pass
    return n


# ───────────────────────── VIDEO / GPU ─────────────────────────
HIGH_PLAN = "8c5e7fda-e8bf-4a96-9a85-a6e23a8c635c"
GPU_PREF_KEY = r"Software\Microsoft\DirectX\UserGpuPreferences"
AUTO_FIXES = ("gpu_pref", "plan", "enable_nv")
GUID_RE = r"([0-9a-fA-F]{8}(?:-[0-9a-fA-F]{4}){3}-[0-9a-fA-F]{12})"
NV_DOWNLOAD = "https://www.nvidia.com/Download/index.aspx"
DX_DOWNLOAD = "https://www.microsoft.com/download/details.aspx?id=8109"


def num(x):
    try:
        return float(str(x).strip())
    except Exception:
        return None


def ps_json(script, timeout=30):
    try:
        r = subprocess.run(["powershell", "-NoProfile", "-NonInteractive", "-Command",
                            script + " | ConvertTo-Json -Compress -Depth 3"],
                           capture_output=True, text=True, errors="replace", timeout=timeout, creationflags=NOWIN)
        out = (r.stdout or "").strip()
        data = json.loads(out) if out else []
    except Exception:
        return []
    if isinstance(data, dict):
        return [data]
    return data if isinstance(data, list) else []


def video_controllers():
    return ps_json("Get-CimInstance Win32_VideoController | Select-Object Name,AdapterCompatibility,AdapterRAM,"
                   "DriverVersion,@{n='DriverDate';e={if($_.DriverDate){$_.DriverDate.ToString('yyyy-MM-dd')}}},"
                   "Status,ConfigManagerErrorCode,PNPDeviceID")


def nvidia_pnp():
    rows = ps_json("Get-CimInstance Win32_PnPEntity | Where-Object { $_.PNPDeviceID -like 'PCI\\VEN_10DE*' } | "
                   "Select-Object Name,PNPClass,PNPDeviceID,ConfigManagerErrorCode,Status")
    out = []
    for r in rows:
        nm = (r.get("Name") or "").lower()
        if r.get("PNPClass") == "Display" or (any(k in nm for k in ("vga", "nvidia", "geforce", "video", "vídeo")) and "audio" not in nm):
            out.append(r)
    return out


def nv_version(drv):
    """27.21.14.6109 (Windows) → 461.09 (número que muestra NVIDIA)."""
    try:
        p = drv.split(".")
        s = p[2][-1] + p[3]
        return f"{s[:3]}.{s[3:]}"
    except Exception:
        return drv


def find_smi():
    p = shutil.which("nvidia-smi")
    if p:
        return p
    for c in (r"C:\Windows\System32\nvidia-smi.exe", r"C:\Program Files\NVIDIA Corporation\NVSMI\nvidia-smi.exe"):
        if os.path.exists(c):
            return c
    return None


def smi_query():
    smi = find_smi()
    if not smi:
        return None
    sets = ["name,driver_version,memory.total,memory.used,utilization.gpu,temperature.gpu,pstate,clocks.gr,clocks.max.gr",
            "name,driver_version,memory.total,memory.used,utilization.gpu,temperature.gpu,pstate",
            "name,memory.total,memory.used,utilization.gpu"]
    for fields in sets:
        out = run([smi, f"--query-gpu={fields}", "--format=csv,noheader,nounits"], 10).strip()
        low = out.lower()
        if out and not any(w in low for w in ("invalid", "error", "failed", "not recognized")):
            vals = [v.strip() for v in out.splitlines()[0].split(",")]
            return dict(zip(fields.split(","), vals))
    return None


def gpu_engine_usage():
    """{pid: {luid: % uso}} usando los contadores de Windows (independiente del idioma)."""
    rows = ps_json("Get-CimInstance Win32_PerfFormattedData_GPUPerformanceCounters_GPUEngine | "
                   "Where-Object { $_.UtilizationPercentage -gt 0 } | Select-Object Name,UtilizationPercentage")
    res = {}
    for r in rows:
        m = re.search(r"pid_(\d+)_luid_0x([0-9a-fA-F]+)_0x([0-9a-fA-F]+)", r.get("Name") or "")
        if not m:
            continue
        pid = int(m.group(1))
        luid = (int(m.group(2), 16) << 32) | int(m.group(3), 16)
        d = res.setdefault(pid, {})
        d[luid] = d.get(luid, 0) + float(r.get("UtilizationPercentage") or 0)
    return res


def dx_adapters():
    """{luid: descripción} desde el registro de DirectX (si Windows lo guarda)."""
    m = {}
    if not winreg:
        return m
    try:
        with winreg.OpenKey(winreg.HKEY_LOCAL_MACHINE, r"SOFTWARE\Microsoft\DirectX") as k:
            i = 0
            while True:
                try:
                    sub = winreg.EnumKey(k, i)
                except OSError:
                    break
                i += 1
                try:
                    with winreg.OpenKey(k, sub) as s:
                        desc = winreg.QueryValueEx(s, "Description")[0]
                        luid = winreg.QueryValueEx(s, "AdapterLuid")[0]
                        m[int(luid)] = str(desc)
                except OSError:
                    pass
    except OSError:
        pass
    return m


def power_info():
    out = run(["powercfg", "/getactivescheme"])
    m = re.search(GUID_RE + r"\s*(?:\((.*?)\))?", out)
    return (m.group(1).lower(), m.group(2) or "") if m else (None, "")


def set_perf_plan():
    run(["powercfg", "/setactive", HIGH_PLAN])
    if power_info()[0] != HIGH_PLAN:
        m = re.search(GUID_RE, run(["powercfg", "/duplicatescheme", HIGH_PLAN]))
        if m:
            run(["powercfg", "/setactive", m.group(1)])
    # «Gráficos conmutables» al máximo rendimiento (solo con cargador). Si el equipo no lo soporta, se ignora.
    run(["powercfg", "/setacvalueindex", "SCHEME_CURRENT", "e276e160-7cb0-43c6-b20b-73f5dce39954",
         "a1662ab2-9d34-4e53-ba8b-2639b9e20857", "3"])
    run(["powercfg", "/setactive", "SCHEME_CURRENT"])
    return "Plan de energía activo: " + (power_info()[1] or "?")


def set_gpu_pref(exe, high=True):
    with winreg.CreateKey(winreg.HKEY_CURRENT_USER, GPU_PREF_KEY) as k:
        winreg.SetValueEx(k, os.path.normpath(exe), 0, winreg.REG_SZ, "GpuPreference=2;" if high else "GpuPreference=0;")


def get_gpu_pref(exe):
    try:
        with winreg.OpenKey(winreg.HKEY_CURRENT_USER, GPU_PREF_KEY) as k:
            return winreg.QueryValueEx(k, os.path.normpath(exe))[0]
    except OSError:
        return None


def del_gpu_pref(exe):
    try:
        with winreg.OpenKey(winreg.HKEY_CURRENT_USER, GPU_PREF_KEY, 0, winreg.KEY_SET_VALUE) as k:
            winreg.DeleteValue(k, os.path.normpath(exe))
        return True
    except OSError:
        return False


def game_exes(folder):
    out = []
    try:
        for f in os.listdir(folder):
            if f.lower().endswith(".exe") and not f.lower().startswith(("unins", "uninst")):
                out.append(os.path.normpath(os.path.join(folder, f)))
    except OSError:
        pass
    return out


def find_proc(exe_name):
    res = []
    for p in psutil.process_iter(["name"]):
        try:
            if (p.info["name"] or "").lower() == exe_name.lower():
                res.append(p)
        except Exception:
            pass
    return res


def find_pes():
    found = []

    def add(p):
        p = os.path.normpath(p)
        if os.path.isfile(p) and p.lower() not in [x.lower() for x in found]:
            found.append(p)

    roots = [pt.mountpoint for pt in psutil.disk_partitions(all=False) if "cdrom" not in pt.opts.lower()]
    bases = [os.environ.get("ProgramFiles(x86)", ""), os.environ.get("ProgramFiles", "")] + roots
    rels = [r"KONAMI\Pro Evolution Soccer 2013", r"Pro Evolution Soccer 2013", r"PES 2013", r"PES2013",
            r"Games\Pro Evolution Soccer 2013", r"Juegos\Pro Evolution Soccer 2013"]
    for b in bases:
        if b:
            for r in rels:
                add(os.path.join(b, r, "pes2013.exe"))
    if winreg:
        for hive, sub in ((winreg.HKEY_LOCAL_MACHINE, r"SOFTWARE\Microsoft\Windows\CurrentVersion\Uninstall"),
                          (winreg.HKEY_LOCAL_MACHINE, r"SOFTWARE\WOW6432Node\Microsoft\Windows\CurrentVersion\Uninstall")):
            try:
                with winreg.OpenKey(hive, sub) as k:
                    i = 0
                    while True:
                        try:
                            n = winreg.EnumKey(k, i)
                        except OSError:
                            break
                        i += 1
                        try:
                            with winreg.OpenKey(k, n) as s:
                                dn = str(winreg.QueryValueEx(s, "DisplayName")[0]).lower()
                                if "evolution soccer 2013" in dn or "pes 2013" in dn:
                                    add(os.path.join(str(winreg.QueryValueEx(s, "InstallLocation")[0]), "pes2013.exe"))
                        except OSError:
                            pass
            except OSError:
                pass
    for p in find_proc("pes2013.exe"):
        try:
            add(p.exe())
        except Exception:
            pass
    return found


def live_check(pid, exe_name):
    """Dice qué GPU usa el proceso ahora mismo: 'nvidia', 'intel' (otra GPU) o 'unknown'."""
    notes, verdict = [], "unknown"
    q = smi_query()
    util = num(q.get("utilization.gpu")) if q else None
    mem = num(q.get("memory.used")) if q else None
    if q:
        notes.append(f"NVIDIA ahora: uso {util if util is not None else '?'}% · VRAM usada {mem if mem is not None else '?'} MB · estado {q.get('pstate', '?')}")
    smi = find_smi()
    in_smi = None
    if smi:
        out = run([smi], 10)
        if "Processes" in out:
            sec = out.split("Processes")[-1]
            if re.search(r"\bPID\b", sec):
                in_smi = bool(re.search(rf"(?<!\d){pid}(?!\d)", sec)) or exe_name.lower() in sec.lower()
    if in_smi:
        return dict(verdict="nvidia", notes=notes + [f"{exe_name} aparece en la lista de procesos de la NVIDIA."])
    eng = gpu_engine_usage().get(pid, {})
    luids = dx_adapters()
    if eng and luids:
        nv = sum(v for l, v in eng.items() if "nvidia" in luids.get(l, "").lower())
        other = sum(v for l, v in eng.items() if l in luids and "nvidia" not in luids[l].lower())
        notes.append(f"Uso de GPU del juego → NVIDIA {nv:.0f}% · otra GPU {other:.0f}%")
        if nv > 0:
            return dict(verdict="nvidia", notes=notes)
        if other > 0:
            return dict(verdict="intel", notes=notes)
    elif eng:
        notes.append("El juego usa GPU según Windows, pero no se pudo saber a cuál pertenece cada adaptador.")
    if util is not None:
        if util >= 15:
            notes.append("La NVIDIA muestra carga mientras el juego corre (indicio de que la usa).")
            return dict(verdict="nvidia", notes=notes)
        if util < 5 and (mem is None or mem < 250):
            notes.append("La NVIDIA está casi en reposo mientras el juego corre (indicio de que NO la usa).")
            return dict(verdict="intel", notes=notes)
    return dict(verdict="unknown", notes=notes)


def watch_game(exe_name, stop, progress):
    t0 = time.time()
    procs = []
    while not stop.is_set() and time.time() - t0 < 600:
        procs = find_proc(exe_name)
        if procs:
            break
        progress(f"Esperando a que abras {exe_name}… ({int(time.time() - t0)} s)")
        time.sleep(2)
    else:
        return None
    for s in range(20, 0, -1):
        if stop.is_set():
            return None
        progress(f"{exe_name} detectado. Midiendo en {s} s (deja que cargue el menú)…")
        time.sleep(1)
    pid = procs[0].pid
    results = []
    for i in range(3):
        if stop.is_set():
            return None
        if not psutil.pid_exists(pid):
            return dict(verdict="closed", notes=["El juego se cerró antes de terminar la medición."])
        progress(f"Midiendo… ({i + 1}/3)")
        results.append(live_check(pid, exe_name))
        time.sleep(3)
    verdicts = [r["verdict"] for r in results]
    v = "nvidia" if "nvidia" in verdicts else ("intel" if "intel" in verdicts else "unknown")
    return dict(verdict=v, notes=results[-1]["notes"])


def gpu_diagnose(game_exe, progress):
    out = []

    def add(level, title, action="", fix=None, data=None):
        out.append(dict(level=level, title=title, action=action, fix=fix, data=data))

    progress("Leyendo adaptadores de video…")
    ctrls, nvs, smi = video_controllers(), nvidia_pnp(), smi_query()
    is_nv = lambda c: "nvidia" in ((c.get("Name") or "") + (c.get("AdapterCompatibility") or "")).lower()
    has_nv = bool(nvs) or any(is_nv(c) for c in ctrls)
    others = [c for c in ctrls if not is_nv(c)]
    hybrid = has_nv and bool(others)
    for c in ctrls:
        ram, drv = c.get("AdapterRAM") or 0, c.get("DriverVersion") or "?"
        drv_txt = f"{nv_version(drv)} (Windows {drv})" if is_nv(c) else drv
        add("INFO", f"Adaptador: {c.get('Name')} · {human(ram) if ram else 'memoria compartida'} · driver {drv_txt} · {c.get('DriverDate') or '?'}")
    if hybrid:
        add("INFO", "Equipo con gráficos híbridos (integrada + NVIDIA): Windows decide cuál usa cada programa.")
    if not has_nv:
        add("ALTA", "No se detecta ninguna tarjeta NVIDIA.",
            "Revisa la BIOS (gráficos discretos) y el Administrador de dispositivos; si nunca tuvo driver, instálalo.", "open_nv_driver")
    for r in nvs:
        code, nm = r.get("ConfigManagerErrorCode"), r.get("Name") or "NVIDIA"
        if code == 22:
            add("ALTA", f"{nm} está DESACTIVADA en el Administrador de dispositivos.", "Habilitarla (requiere administrador).", "enable_nv", r.get("PNPDeviceID"))
        elif code not in (0, None):
            add("ALTA", f"{nm} tiene un error de driver (código {code}).", "Reinstala el driver oficial de NVIDIA.", "open_nv_driver")
        elif re.search(r"est[aá]ndar|standard|basic|microsoft", nm, re.I):
            add("ALTA", f"La NVIDIA usa un driver genérico de Microsoft ({nm}).", "Instala el driver oficial de NVIDIA.", "open_nv_driver")
    for c in ctrls:
        if is_nv(c) and c.get("DriverDate"):
            try:
                years = (time.time() - time.mktime(time.strptime(c["DriverDate"], "%Y-%m-%d"))) / 31557600
                if years > 4:
                    add("MEDIA", f"Driver NVIDIA antiguo ({c['DriverDate']}).",
                        "Mira en nvidia.com la última versión para tu modelo (las GPU viejas ya no reciben drivers nuevos).", "open_nv_driver")
            except Exception:
                pass
    vram = num(smi.get("memory.total")) if smi else None
    if vram is None:
        vram = next(((c.get("AdapterRAM") or 0) / 1048576 for c in ctrls if is_nv(c) and c.get("AdapterRAM")), None)
    if vram and vram >= 512:
        add("OK", f"La NVIDIA tiene {vram:.0f} MB de memoria: sobra para PES 2013 (pide 512 MB).")
    if smi:
        t = num(smi.get("temperature.gpu"))
        add("INFO", f"NVIDIA (nvidia-smi): temperatura {smi.get('temperature.gpu', '?')} °C · uso {smi.get('utilization.gpu', '?')}% · "
                    f"VRAM {smi.get('memory.used', '?')}/{smi.get('memory.total', '?')} MB · estado {smi.get('pstate', '?')}")
        if t is not None and t >= 85:
            add("ALTA", f"La NVIDIA está muy caliente ({t:.0f} °C): puede bajar su velocidad.", "Limpia ventiladores/rejillas y usa una base ventilada.")
        elif t is not None and t >= 80:
            add("MEDIA", f"La NVIDIA está caliente ({t:.0f} °C).", "Revisa la ventilación del notebook.")
    elif has_nv:
        add("INFO", "No se encontró nvidia-smi: el driver NVIDIA puede estar incompleto. La verificación en vivo será limitada.")
    try:
        b = psutil.sensors_battery()
        if b and not b.power_plugged:
            add("MEDIA", "Estás con batería: Windows reduce el rendimiento gráfico.", "Conecta el cargador para jugar.")
    except Exception:
        pass
    guid, pname = power_info()
    if guid and guid != HIGH_PLAN:
        add("MEDIA", f"Plan de energía actual: «{pname}». Para juegos conviene «Alto rendimiento».",
            "Activar Alto rendimiento y gráficos conmutables al máximo (con cargador).", "plan")
    elif guid:
        add("OK", "Plan de energía: Alto rendimiento.")
    sysdir = os.path.join(os.environ.get("SystemRoot", r"C:\Windows"), "SysWOW64")
    if not os.path.isdir(sysdir):
        sysdir = os.path.join(os.environ.get("SystemRoot", r"C:\Windows"), "System32")
    if IS_WIN and not os.path.exists(os.path.join(sysdir, "d3dx9_43.dll")):
        add("MEDIA", "Falta el runtime de DirectX 9 (d3dx9_43.dll), que usa PES 2013.",
            "Instala «DirectX End-User Runtime» de Microsoft.", "open_dx")
    if game_exe and os.path.isfile(game_exe):
        name = os.path.basename(game_exe)
        pref = get_gpu_pref(game_exe)
        if hybrid:
            if pref and "GpuPreference=2" in pref:
                add("OK", f"{name} tiene asignada la GPU de alto rendimiento (NVIDIA) en Windows.")
            else:
                add("ALTA", f"{name} no tiene asignada la NVIDIA: Windows suele mandar los juegos antiguos (DirectX 9) a la gráfica integrada.",
                    "Asignar la GPU de alto rendimiento a todos los .exe del juego. Es probable que por eso solo veas calidad «media»: "
                    "el juego ofrece las opciones según la gráfica que ve.", "gpu_pref")
        procs = find_proc(name)
        if procs:
            progress("Midiendo qué GPU usa el juego…")
            lc = live_check(procs[0].pid, name)
            if lc["verdict"] == "nvidia":
                add("OK", f"{name} está usando la NVIDIA ahora mismo.")
            elif lc["verdict"] == "intel":
                add("ALTA", f"{name} está usando la gráfica integrada, no la NVIDIA.", "Asignar la GPU NVIDIA al juego y reiniciarlo.", "gpu_pref")
            else:
                add("INFO", f"No se pudo confirmar qué GPU usa {name}. Usa «Vigilar juego» para medir con el juego abierto.")
            for n in lc["notes"]:
                add("INFO", n)
        else:
            add("INFO", f"{name} no está abierto. Para comprobar en vivo, pulsa «Vigilar juego» y abre el juego.")
    else:
        add("INFO", "No elegiste un juego: usa «Buscar PES 2013» o «Elegir .exe…» para revisar su asignación de GPU.")
    if not any(f["level"] in ("ALTA", "MEDIA") for f in out):
        add("OK", "No se detectaron problemas de video.")
    return out


def apply_fix(fix, data, game_exe):
    if fix == "gpu_pref":
        if not game_exe or not os.path.isfile(game_exe):
            raise RuntimeError("Elige primero el .exe del juego.")
        exes = game_exes(os.path.dirname(game_exe))
        if os.path.normpath(game_exe) not in exes:
            exes.append(os.path.normpath(game_exe))
        for e in exes:
            set_gpu_pref(e, True)
        return "GPU de alto rendimiento asignada a: " + ", ".join(os.path.basename(e) for e in exes)
    if fix == "plan":
        return set_perf_plan()
    if fix == "enable_nv":
        iid = str(data or "").replace("'", "")
        o = run(["powershell", "-NoProfile", "-Command", f"Enable-PnpDevice -InstanceId '{iid}' -Confirm:$false"], 40).strip()
        return "Orden enviada para habilitar la NVIDIA. " + (o[:200] if o else "Si no aparece activa, reinicia el equipo.")
    raise RuntimeError("Acción no automática.")


def open_fix(fix):
    if fix == "open_nv_driver":
        webbrowser.open(NV_DOWNLOAD)
    elif fix == "open_dx":
        webbrowser.open(DX_DOWNLOAD)



# ───────────────────────── PROTECCIÓN (aplicar cambios) ─────────────────────────
def ps(cmd, timeout=60):
    return run(["powershell", "-NoProfile", "-ExecutionPolicy", "Bypass", "-Command", cmd], timeout).strip()


def reg_get(hive, path, name):
    if not winreg:
        return None
    try:
        with winreg.OpenKey(hive, path, 0, winreg.KEY_READ | winreg.KEY_WOW64_64KEY) as k:
            return winreg.QueryValueEx(k, name)[0]
    except OSError:
        return None


def reg_set(hive, path, name, val):
    with winreg.CreateKeyEx(hive, path, 0, winreg.KEY_SET_VALUE | winreg.KEY_WOW64_64KEY) as k:
        winreg.SetValueEx(k, name, 0, winreg.REG_DWORD, int(val))


def reg_del(hive, path, name):
    try:
        with winreg.OpenKey(hive, path, 0, winreg.KEY_SET_VALUE | winreg.KEY_WOW64_64KEY) as k:
            winreg.DeleteValue(k, name)
    except OSError:
        pass


HKLM = winreg.HKEY_LOCAL_MACHINE if winreg else None
HKCU = winreg.HKEY_CURRENT_USER if winreg else None
K_TS = r"SYSTEM\CurrentControlSet\Control\Terminal Server"
K_RA = r"SYSTEM\CurrentControlSet\Control\Remote Assistance"
K_EXP = r"SOFTWARE\Microsoft\Windows\CurrentVersion\Policies\Explorer"
K_DNS = r"SOFTWARE\Policies\Microsoft\Windows NT\DNSClient"
K_INET = r"Software\Microsoft\Windows\CurrentVersion\Internet Settings"
SMB_RULE = "PCGuardian bloquear SMB entrante"
GUEST = "Get-LocalUser | Where-Object {$_.SID.Value -like '*-501'}"


def _bool(txt):
    t = txt.strip().lower()
    return True if t == "true" else False if t == "false" else None


def _chk_fw():
    off = ps("(Get-NetFirewallProfile | Where-Object {-not $_.Enabled}).Name")
    if off == "" and ps("(Get-NetFirewallProfile).Count") == "":
        return None, "No se pudo leer"
    return (off == ""), ("Activo en todos los perfiles" if off == "" else "Desactivado en: " + off.replace("\n", ", "))


def _chk_rt():
    v = _bool(ps("(Get-MpPreference).DisableRealtimeMonitoring"))
    return (None, "No disponible (¿otro antivirus?)") if v is None else (not v, "Activa" if not v else "DESACTIVADA")


def _chk_pua():
    v = ps("(Get-MpPreference).PUAProtection")
    return (None, "No disponible") if v == "" else (v == "1", "Activa" if v == "1" else "Desactivada")


def _chk_smb1():
    v = _bool(ps("(Get-SmbServerConfiguration).EnableSMB1Protocol"))
    return (None, "No disponible") if v is None else (not v, "Desactivado" if not v else "ACTIVADO (obsoleto e inseguro)")


def _chk_regeq(hive, path, name, good, ok_txt, bad_txt):
    def f():
        v = reg_get(hive, path, name)
        return (v == good), (ok_txt if v == good else bad_txt)
    return f


def _chk_proxy():
    on = reg_get(HKCU, K_INET, "ProxyEnable") == 1
    return (not on), ("Sin proxy" if not on else "Proxy activo: " + str(reg_get(HKCU, K_INET, "ProxyServer") or ""))


def _chk_guest():
    v = _bool(ps(GUEST + " | Select-Object -ExpandProperty Enabled"))
    return (None, "No disponible") if v is None else (not v, "Desactivada" if not v else "ACTIVADA")


def _chk_smbrule():
    r = ps(f"(Get-NetFirewallRule -DisplayName '{SMB_RULE}' -ErrorAction SilentlyContinue).Enabled")
    return (r != ""), ("Bloqueado desde la red" if r != "" else "Abierto a la red local")


def _psok(cmd):
    out = ps(cmd)
    if re.search(r"(exception|error|no se puede|cannot|denied|acceso denegado)", out, re.I):
        raise RuntimeError(out[:200])


def _fix_smbrule():
    _psok(f"New-NetFirewallRule -DisplayName '{SMB_RULE}' -Direction Inbound -Action Block "
          f"-Protocol TCP -LocalPort 135,139,445 -Profile Any")


# id, título, explicación, marcado por defecto, comprobar, arreglar, deshacer (None = no se ofrece)
HARDEN = [
    ("fw", "Firewall de Windows activo", "Bloquea conexiones entrantes no pedidas.", True, _chk_fw,
     lambda: _psok("Set-NetFirewallProfile -Profile Domain,Public,Private -Enabled True"), None),
    ("rt", "Defender: protección en tiempo real", "Detecta virus mientras trabajas.", True, _chk_rt,
     lambda: _psok("Set-MpPreference -DisableRealtimeMonitoring $false"), None),
    ("pua", "Defender: bloquear programas no deseados", "Frena adware y programas basura.", True, _chk_pua,
     lambda: _psok("Set-MpPreference -PUAProtection Enabled"),
     lambda: _psok("Set-MpPreference -PUAProtection Disabled")),
    ("smb1", "Desactivar SMBv1", "Protocolo viejo usado por gusanos como WannaCry.", True, _chk_smb1,
     lambda: _psok("Set-SmbServerConfiguration -EnableSMB1Protocol $false -Force"), None),
    ("rdp", "Escritorio Remoto (RDP) apagado", "Evita que alguien controle tu PC por red.", True,
     _chk_regeq(HKLM, K_TS, "fDenyTSConnections", 1, "Apagado", "ENCENDIDO"),
     lambda: reg_set(HKLM, K_TS, "fDenyTSConnections", 1),
     lambda: reg_set(HKLM, K_TS, "fDenyTSConnections", 0)),
    ("ra", "Asistencia remota apagada", "Impide pedidos de ayuda remota hacia tu PC.", True,
     _chk_regeq(HKLM, K_RA, "fAllowToGetHelp", 0, "Apagada", "Permitida"),
     lambda: reg_set(HKLM, K_RA, "fAllowToGetHelp", 0),
     lambda: reg_set(HKLM, K_RA, "fAllowToGetHelp", 1)),
    ("auto", "Desactivar AutoRun de USB/discos", "Evita que un USB infectado se ejecute solo.", True,
     _chk_regeq(HKLM, K_EXP, "NoDriveTypeAutoRun", 255, "Desactivado", "Activo"),
     lambda: reg_set(HKLM, K_EXP, "NoDriveTypeAutoRun", 255),
     lambda: reg_del(HKLM, K_EXP, "NoDriveTypeAutoRun")),
    ("llmnr", "Desactivar LLMNR", "Truco usado para suplantar nombres y robar claves en la red.", True,
     _chk_regeq(HKLM, K_DNS, "EnableMulticast", 0, "Desactivado", "Activo"),
     lambda: reg_set(HKLM, K_DNS, "EnableMulticast", 0),
     lambda: reg_del(HKLM, K_DNS, "EnableMulticast")),
    ("guest", "Cuenta Invitado desactivada", "Una cuenta menos que alguien pueda usar.", True, _chk_guest,
     lambda: _psok(GUEST + " | Disable-LocalUser"),
     lambda: _psok(GUEST + " | Enable-LocalUser")),
    ("proxy", "Quitar proxy del usuario", "Un proxy ajeno puede espiar tu tráfico (solo si no lo pusiste tú).", False, _chk_proxy,
     lambda: reg_set(HKCU, K_INET, "ProxyEnable", 0),
     lambda: reg_set(HKCU, K_INET, "ProxyEnable", 1)),
    ("smbblock", "Bloquear compartir archivos (puertos 135/139/445)", "Cierra los puertos que viste en el escaneo. "
     "Desmárcalo si compartes carpetas o impresora con otros equipos.", False, _chk_smbrule, _fix_smbrule,
     lambda: _psok(f"Remove-NetFirewallRule -DisplayName '{SMB_RULE}'")),
]


def check_all(progress):
    res = []
    for hid, title, why, default, chk, fix, undo in HARDEN:
        progress(f"Comprobando: {title}…")
        try:
            ok, txt = chk()
        except Exception as e:
            ok, txt = None, f"Error: {e}"
        res.append((hid, ok, txt))
    return res


def apply_items(ids, undo, progress):
    out = []
    by = {h[0]: h for h in HARDEN}
    for hid in ids:
        h = by[hid]
        fn = h[6] if undo else h[5]
        if fn is None:
            out.append((hid, False, "no se ofrece deshacer"))
            continue
        progress(("Deshaciendo: " if undo else "Aplicando: ") + h[1])
        try:
            fn()
            out.append((hid, True, "listo"))
        except Exception as e:
            out.append((hid, False, str(e) or "falló (¿administrador?)"))
    return out



# ───────────────────────── MEMORIA (RAM y archivo de paginación) ─────────────────────────
def ps_try(cmd, timeout=90):
    out = ps("$ErrorActionPreference='Stop'; try { " + cmd + " ; 'OK_PCG' } catch { 'ERR_PCG: ' + $_.Exception.Message }", timeout)
    if "OK_PCG" not in out or "ERR_PCG" in out:
        raise RuntimeError(out.replace("OK_PCG", "").strip()[:250] or "no se pudo aplicar (¿administrador?)")
    return out.replace("OK_PCG", "").strip()


def mem_report(progress):
    R = []
    vm, sw = psutil.virtual_memory(), psutil.swap_memory()
    R.append(("H", f"RAM: {human(vm.used)} usados de {human(vm.total)} ({vm.percent:.0f}%) · "
                   f"archivo de paginación en uso: {human(sw.used)} de {human(sw.total)}"))
    progress("Leyendo módulos de memoria…")
    mods = [l.strip() for l in ps("Get-CimInstance Win32_PhysicalMemory | ForEach-Object { '{0:N0} GB · {1} MHz · {2}' -f ($_.Capacity/1GB), $_.Speed, $_.Manufacturer }").splitlines() if l.strip()]
    arr = ps("Get-CimInstance Win32_PhysicalMemoryArray | ForEach-Object { '{0}|{1:N0}' -f $_.MemoryDevices, ($_.MaxCapacity/1MB) }").splitlines()
    for m in mods:
        R.append(("INFO", f"Módulo instalado: {m}"))
    try:
        slots, maxgb = arr[0].strip().split("|")
        R.append(("INFO", f"Según el firmware: {slots} ranura(s), máximo {maxgb} GB."))
        if mods and int(slots) > len(mods):
            R.append(("OK", "Parece haber una ranura libre: ampliar la RAM físicamente es la mejora que más se nota. "
                            "Confirma el tipo (DDR4 SODIMM, etc.) antes de comprar."))
        elif mods:
            R.append(("MEDIA", "No se ven ranuras libres (la memoria puede ir soldada). Mira el manual del modelo antes de comprar RAM."))
    except Exception:
        pass
    progress("Leyendo discos…")
    for l in ps("Get-PhysicalDisk | ForEach-Object { '{0} · {1} · {2:N0} GB' -f $_.FriendlyName, $_.MediaType, ($_.Size/1GB) }").splitlines():
        if l.strip():
            R.append(("INFO", f"Disco: {l.strip()}"))
    for p in psutil.disk_partitions():
        try:
            u = psutil.disk_usage(p.mountpoint)
            R.append(("INFO", f"  {p.mountpoint}  libre {human(u.free)} de {human(u.total)}"))
        except Exception:
            pass
    pf = [l.strip() for l in ps("Get-CimInstance Win32_PageFileUsage | ForEach-Object { '{0}  tamaño {1} MB · en uso {2} MB · pico {3} MB' -f $_.Name,$_.AllocatedBaseSize,$_.CurrentUsage,$_.PeakUsage }").splitlines() if l.strip()]
    auto = ps("(Get-CimInstance Win32_ComputerSystem).AutomaticManagedPagefile").lower()
    R.append(("H", "Archivo de paginación (memoria virtual en disco)"))
    R.append(("INFO", "Gestión: " + ("automática (Windows decide)" if auto == "true" else "manual" if auto == "false" else "desconocida")))
    for l in pf:
        R.append(("INFO", l))
    agg = {}
    for p in psutil.process_iter(["name", "memory_info"]):
        try:
            mi = p.info.get("memory_info")
            if mi:
                agg[p.info.get("name") or "?"] = agg.get(p.info.get("name") or "?", 0) + mi.rss
        except Exception:
            pass
    R.append(("H", "Programas que más RAM usan (sumando todos sus procesos)"))
    for n, b in sorted(agg.items(), key=lambda x: -x[1])[:10]:
        R.append(("INFO", f"  {n:<28} {human(b)}"))
    edge = agg.get("msedge.exe", 0)
    if edge > vm.total * 0.2:
        R.append(("MEDIA", "Edge usa mucha RAM: cierra pestañas y activa 'Pestañas en suspensión' en Configuración > Sistema y rendimiento."))
    if vm.total < 6 * 2**30 and vm.percent > 80:
        R.append(("MEDIA", "Con menos de 6 GB, Windows 11 va justo. El archivo de paginación evita cierres por falta de memoria, "
                           "pero es mucho más lento que RAM real; lo que de verdad acelera es ampliar la RAM."))
    return R


def set_pagefile(drive, ini, mx):
    drive = drive.strip().upper().rstrip("\\")
    if not re.fullmatch(r"[A-Z]:", drive):
        raise ValueError("Unidad inválida")
    ini, mx = int(ini), int(mx)
    if ini < 1024 or mx < ini or mx > 65536:
        raise ValueError("Tamaños inválidos: el inicial debe ser ≥ 1024 MB y el máximo ≥ inicial.")
    free = psutil.disk_usage(drive + "\\").free / 1048576
    if free < mx + 5120:
        raise ValueError(f"Poco espacio libre en {drive} ({free / 1024:.0f} GB). Deja al menos 5 GB libres después del máximo.")
    ps_try("Set-CimInstance -InputObject (Get-CimInstance Win32_ComputerSystem) -Property @{AutomaticManagedPagefile=$false}; "
           "Get-CimInstance Win32_PageFileSetting | Remove-CimInstance; "
           f"New-CimInstance -ClassName Win32_PageFileSetting -Property @{{Name='{drive}\\pagefile.sys'}} | Out-Null; "
           f"Get-CimInstance Win32_PageFileSetting | Set-CimInstance -Property @{{InitialSize=[uint32]{ini}; MaximumSize=[uint32]{mx}}}")


def pagefile_auto():
    ps_try("Get-CimInstance Win32_PageFileSetting | Remove-CimInstance; "
           "Set-CimInstance -InputObject (Get-CimInstance Win32_ComputerSystem) -Property @{AutomaticManagedPagefile=$true}")


# ───────────────────────── INTERFAZ ─────────────────────────
class App(tk.Tk):
    def __init__(self):
        super().__init__()
        self.title("PC Guardian" + (" — Administrador" if is_admin() else " — sin administrador (funciones limitadas)"))
        self.geometry("1120x740")
        self.q = queue.Queue()
        self.status = tk.StringVar(value="Listo")
        ttk.Label(self, textvariable=self.status, anchor="w", relief="sunken").pack(fill="x", side="bottom")
        nb = ttk.Notebook(self)
        nb.pack(fill="both", expand=True)
        self.t_net, self.t_diag, self.t_boot, self.t_clean, self.t_dup, self.t_gpu, self.t_prot, self.t_mem = (ttk.Frame(nb) for _ in range(8))
        for t, n in ((self.t_net, "  Red  "), (self.t_diag, "  Diagnóstico  "), (self.t_boot, "  Arranque  "),
                     (self.t_gpu, "  Video / GPU  "), (self.t_clean, "  Limpieza  "), (self.t_dup, "  Duplicados  "), (self.t_prot, "  Protección  "), (self.t_mem, "  Memoria  ")):
            nb.add(t, text=n)
        self.build_net(); self.build_diag(); self.build_boot(); self.build_clean(); self.build_dup(); self.build_gpu(); self.build_prot(); self.build_mem()
        self.after(100, self.poll)

    # ---- infraestructura ----
    def poll(self):
        try:
            while True:
                fn, arg = self.q.get_nowait()
                fn(arg)
        except queue.Empty:
            pass
        self.after(100, self.poll)

    def prog(self, msg):
        self.q.put((self.status.set, msg))

    def bg(self, work, done, msg="Trabajando…"):
        self.status.set(msg)

        def finish(r):
            if isinstance(r, Exception):
                self.status.set("Error")
                messagebox.showerror("Error", str(r))
            else:
                done(r)

        def t():
            try:
                r = work()
            except Exception as e:
                r = e
            self.q.put((finish, r))
        threading.Thread(target=t, daemon=True).start()

    def make_text(self, parent, height=14):
        w = ScrolledText(parent, height=height, wrap="word", font=("Consolas", 10))
        w.tag_config("ALTA", foreground="#c62828", font=("Consolas", 10, "bold"))
        w.tag_config("MEDIA", foreground="#e65100")
        w.tag_config("INFO", foreground="#1565c0")
        w.tag_config("OK", foreground="#2e7d32")
        w.tag_config("H", font=("Consolas", 11, "bold"))
        return w

    def say(self, w, level, text):
        w.insert("end", (f"[{level}] " if level in ("ALTA", "MEDIA", "INFO", "OK") else "") + text + "\n",
                 level if level in ("ALTA", "MEDIA", "INFO", "OK", "H") else "")
        w.see("end")

    def toggle(self, tree, ev):
        if tree.identify_region(ev.x, ev.y) in ("heading", "separator", "nothing"):
            return
        it = tree.identify_row(ev.y)
        if not it:
            return
        t = tree.item(it, "text")
        if t.startswith(("☑", "☐")):
            tree.item(it, text=("☐" if t[0] == "☑" else "☑") + t[1:])

    # ---- Red ----
    def build_net(self):
        f = self.t_net
        bar = ttk.Frame(f); bar.pack(fill="x", padx=8, pady=6)
        self.var_ports = tk.BooleanVar(value=True)
        ttk.Button(bar, text="Escanear red local", command=self.do_net).pack(side="left")
        ttk.Button(bar, text="Revisar conexiones y configuración", command=self.do_sec).pack(side="left", padx=6)
        ttk.Checkbutton(bar, text="Incluir puertos comunes", variable=self.var_ports).pack(side="left", padx=6)
        ttk.Button(bar, text="Reiniciar referencia", command=self.reset_base).pack(side="right")
        cols = [("ip", "IP", 120), ("mac", "MAC", 150), ("name", "Nombre", 230), ("ports", "Puertos abiertos", 260), ("flag", "Estado", 200)]
        self.tr_dev = ttk.Treeview(f, columns=[c[0] for c in cols], show="headings", height=9)
        for c, t, w in cols:
            self.tr_dev.heading(c, text=t); self.tr_dev.column(c, width=w)
        self.tr_dev.pack(fill="x", padx=8)
        self.rep_net = self.make_text(f, 16)
        self.rep_net.pack(fill="both", expand=True, padx=8, pady=8)

    def do_net(self):
        self.rep_net.delete("1.0", "end"); self.tr_dev.delete(*self.tr_dev.get_children())
        wp = self.var_ports.get()
        self.bg(lambda: scan_network(self.prog, wp), self.net_done, "Escaneando la red…")

    def net_done(self, r):
        for d in r["devices"]:
            ports = ", ".join(f"{p} ({PORTS[p]})" for p in d["ports"])
            self.tr_dev.insert("", "end", values=(d["ip"], d["mac"], d["name"], ports, d["flag"]))
        self.say(self.rep_net, "H", f"Red {r['net']} · router {r['gw']} · {len(r['devices'])} equipos")
        for lvl, t in sorted(r["findings"], key=lambda x: ["ALTA", "MEDIA", "INFO", "OK"].index(x[0])):
            self.say(self.rep_net, lvl, t)
        self.status.set("Escaneo terminado")

    def do_sec(self):
        self.rep_net.delete("1.0", "end")
        self.bg(lambda: security_check(self.prog), self.sec_done, "Revisando seguridad…")

    def sec_done(self, F):
        self.say(self.rep_net, "H", "Conexiones y configuración de este PC")
        for lvl, t in sorted(F, key=lambda x: ["ALTA", "MEDIA", "OK", "INFO"].index(x[0])):
            self.say(self.rep_net, lvl, t)
        self.status.set("Revisión terminada")

    def reset_base(self):
        st = load_state(); st.pop("devices", None); st.pop("gw_mac", None); save_state(st)
        messagebox.showinfo("Listo", "Referencia borrada. El próximo escaneo guardará una nueva lista.")

    # ---- Diagnóstico ----
    def build_diag(self):
        f = self.t_diag
        bar = ttk.Frame(f); bar.pack(fill="x", padx=8, pady=6)
        ttk.Button(bar, text="Ejecutar diagnóstico", command=self.do_diag).pack(side="left")
        self.lbl_score = ttk.Label(bar, text="", font=("Segoe UI", 16, "bold")); self.lbl_score.pack(side="left", padx=20)
        self.rep_diag = self.make_text(f, 25); self.rep_diag.pack(fill="both", expand=True, padx=8, pady=8)

    def do_diag(self):
        self.rep_diag.delete("1.0", "end")
        self.bg(lambda: diagnose(self.prog), self.diag_done, "Diagnosticando…")

    def diag_done(self, r):
        L, score, tips = r
        for l in L:
            self.say(self.rep_diag, "", l)
        self.say(self.rep_diag, "H", "\nRecomendaciones")
        for t in tips or ["Todo se ve bien."]:
            self.say(self.rep_diag, "MEDIA" if tips else "OK", t)
        self.lbl_score.config(text=f"Salud del PC: {score}/100")
        self.status.set("Diagnóstico terminado")

    # ---- Arranque ----
    def build_boot(self):
        f = self.t_boot
        bar = ttk.Frame(f); bar.pack(fill="x", padx=8, pady=6)
        ttk.Button(bar, text="Actualizar lista", command=self.load_boot).pack(side="left")
        ttk.Button(bar, text="Desactivar seleccionado", command=lambda: self.set_boot(False)).pack(side="left", padx=6)
        ttk.Button(bar, text="Activar seleccionado", command=lambda: self.set_boot(True)).pack(side="left")
        ttk.Label(f, text="No se borra nada: desactivar es reversible (igual que el Administrador de tareas).").pack(anchor="w", padx=8)
        cols = [("name", "Nombre", 220), ("cmd", "Comando", 520), ("origin", "Origen", 170), ("st", "Estado", 90)]
        self.tr_boot = ttk.Treeview(f, columns=[c[0] for c in cols], show="headings")
        for c, t, w in cols:
            self.tr_boot.heading(c, text=t); self.tr_boot.column(c, width=w)
        self.tr_boot.pack(fill="both", expand=True, padx=8, pady=8)
        self.boot = []
        self.load_boot()

    def load_boot(self):
        self.boot = startup_entries()
        self.tr_boot.delete(*self.tr_boot.get_children())
        for i, e in enumerate(self.boot):
            self.tr_boot.insert("", "end", iid=str(i), values=(e["name"], e["cmd"], e["origin"], "Activo" if e["enabled"] else "Desactivado"))

    def set_boot(self, enable):
        sel = self.tr_boot.selection()
        if not sel:
            return
        errs = 0
        for i in sel:
            try:
                set_startup(self.boot[int(i)], enable)
            except Exception:
                errs += 1
        self.load_boot()
        if errs:
            messagebox.showwarning("Permisos", f"{errs} entrada(s) requieren ejecutar como administrador.")


    # ---- Protección ----
    def build_prot(self):
        f = self.t_prot
        bar = ttk.Frame(f); bar.pack(fill="x", padx=8, pady=6)
        ttk.Button(bar, text="Revisar estado", command=self.do_prot_check).pack(side="left")
        ttk.Button(bar, text="Aplicar protección seleccionada", command=self.do_prot_apply).pack(side="left", padx=6)
        ttk.Button(bar, text="Deshacer seleccionada", command=self.do_prot_undo).pack(side="left")
        ttk.Button(bar, text="Actualizar Defender", command=self.do_mp_update).pack(side="right")
        ttk.Button(bar, text="Escaneo rápido de virus", command=self.do_mp_scan).pack(side="right", padx=6)
        ttk.Label(f, text="Haz clic en una fila para marcar ☑/☐. Se aplican solo las marcadas. "
                          "Esto protege ESTE PC; Telnet/FTP del router se cambian en el router.",
                  wraplength=1050, justify="left").pack(anchor="w", padx=8)
        cols = [("st", "Estado actual", 260), ("why", "Para qué sirve", 520)]
        self.tr_prot = ttk.Treeview(f, columns=[c[0] for c in cols], height=13)
        self.tr_prot.heading("#0", text="Protección"); self.tr_prot.column("#0", width=330)
        for c, t, w in cols:
            self.tr_prot.heading(c, text=t); self.tr_prot.column(c, width=w)
        self.tr_prot.pack(fill="x", padx=8)
        self.tr_prot.bind("<Button-1>", lambda ev: self.toggle(self.tr_prot, ev))
        for h in HARDEN:
            self.tr_prot.insert("", "end", iid=h[0], text=("☑ " if h[3] else "☐ ") + h[1], values=("—", h[2]))
        self.rep_prot = self.make_text(f, 10)
        self.rep_prot.pack(fill="both", expand=True, padx=8, pady=8)

    def prot_selected(self):
        return [i for i in self.tr_prot.get_children() if self.tr_prot.item(i, "text").startswith("☑")]

    def do_prot_check(self):
        self.bg(lambda: check_all(self.prog), self.prot_checked, "Revisando protecciones…")

    def prot_checked(self, res):
        self.rep_prot.delete("1.0", "end")
        bad = 0
        for hid, ok, txt in res:
            self.tr_prot.set(hid, "st", ("✔ " if ok else "✖ " if ok is False else "? ") + txt)
            t = self.tr_prot.item(hid, "text")
            if ok is False:
                bad += 1
                self.tr_prot.item(hid, text="☑" + t[1:] if hid not in ("proxy", "smbblock") else t)
            elif ok:
                self.tr_prot.item(hid, text="☐" + t[1:])
        self.say(self.rep_prot, "H", f"{bad} punto(s) por mejorar. Revisa las filas marcadas y pulsa Aplicar.")
        self.status.set("Revisión terminada")

    def do_prot_apply(self):
        ids = self.prot_selected()
        if not ids:
            return
        if not is_admin():
            messagebox.showwarning("Administrador", "Ejecuta PC Guardian como administrador para aplicar cambios.")
            return
        if not messagebox.askyesno("Confirmar", f"¿Aplicar {len(ids)} cambio(s) de protección?\nLa mayoría se pueden deshacer desde aquí."):
            return
        self.bg(lambda: apply_items(ids, False, self.prog), lambda r: self.prot_done(r, "Aplicado"), "Aplicando…")

    def do_prot_undo(self):
        ids = self.prot_selected()
        if not ids:
            return
        if not is_admin():
            messagebox.showwarning("Administrador", "Ejecuta PC Guardian como administrador.")
            return
        self.bg(lambda: apply_items(ids, True, self.prog), lambda r: self.prot_done(r, "Deshecho"), "Deshaciendo…")

    def prot_done(self, res, verb):
        names = {h[0]: h[1] for h in HARDEN}
        self.rep_prot.delete("1.0", "end")
        for hid, ok, msg in res:
            self.say(self.rep_prot, "OK" if ok else "MEDIA", f"{verb if ok else 'No se pudo'}: {names[hid]} — {msg}")
        self.do_prot_check()

    def do_mp_update(self):
        self.bg(lambda: ps("Update-MpSignature", 300), lambda o: (self.rep_prot.delete("1.0", "end"),
                self.say(self.rep_prot, "OK", "Firmas de Defender actualizadas." if not o else o[:300]),
                self.status.set("Listo")), "Actualizando Defender…")

    def do_mp_scan(self):
        if not messagebox.askyesno("Escaneo rápido", "Puede tardar varios minutos. ¿Continuar?"):
            return
        self.bg(lambda: ps("Start-MpScan -ScanType QuickScan; (Get-MpThreatDetection | Measure-Object).Count", 3600),
                lambda o: (self.rep_prot.delete("1.0", "end"),
                           self.say(self.rep_prot, "OK", f"Escaneo terminado. Amenazas registradas por Defender: {o or '0'}. "
                                    "Revísalas en Seguridad de Windows."), self.status.set("Listo")),
                "Escaneando con Defender…")


    # ---- Memoria ----
    def build_mem(self):
        f = self.t_mem
        bar = ttk.Frame(f); bar.pack(fill="x", padx=8, pady=6)
        ttk.Button(bar, text="Ver estado de memoria", command=self.do_mem).pack(side="left")
        ttk.Button(bar, text="Aplicar archivo de paginación", command=self.do_pf).pack(side="left", padx=6)
        ttk.Button(bar, text="Volver a automático", command=self.do_pf_auto).pack(side="left")
        ttk.Label(f, text="El archivo de paginación es memoria virtual: usa espacio del disco cuando la RAM se llena. "
                          "Evita cierres por falta de memoria, pero NO es tan rápido como RAM real. Requiere reiniciar el PC. "
                          "Úsalo solo en un disco SSD.", wraplength=1050, justify="left").pack(anchor="w", padx=8)
        row = ttk.Frame(f); row.pack(fill="x", padx=8, pady=6)
        drives = []
        for p in psutil.disk_partitions():
            if "fixed" in p.opts.lower():
                drives.append(p.mountpoint.rstrip("\\"))
        drives = drives or ["C:"]
        gb = int(-(-psutil.virtual_memory().total // 2**30))
        self.v_drv = tk.StringVar(value="C:" if "C:" in drives else drives[0])
        self.v_ini = tk.StringVar(value=str(gb * 1024))
        self.v_max = tk.StringVar(value=str(gb * 2048))
        ttk.Label(row, text="Unidad:").pack(side="left")
        ttk.Combobox(row, textvariable=self.v_drv, values=drives, width=5, state="readonly").pack(side="left", padx=4)
        ttk.Label(row, text="Tamaño inicial (MB):").pack(side="left", padx=(12, 0))
        ttk.Entry(row, textvariable=self.v_ini, width=8).pack(side="left", padx=4)
        ttk.Label(row, text="Máximo (MB):").pack(side="left", padx=(12, 0))
        ttk.Entry(row, textvariable=self.v_max, width=8).pack(side="left", padx=4)
        ttk.Label(row, text="(sugerido: 1x y 2x tu RAM)").pack(side="left", padx=8)
        self.rep_mem = self.make_text(f, 20)
        self.rep_mem.pack(fill="both", expand=True, padx=8, pady=8)

    def do_mem(self):
        self.rep_mem.delete("1.0", "end")
        self.bg(lambda: mem_report(self.prog), self.mem_done, "Leyendo memoria…")

    def mem_done(self, R):
        for lvl, t in R:
            self.say(self.rep_mem, lvl, t)
        self.status.set("Listo")

    def do_pf(self):
        if not is_admin():
            messagebox.showwarning("Administrador", "Ejecuta PC Guardian como administrador.")
            return
        d, i, m = self.v_drv.get(), self.v_ini.get(), self.v_max.get()
        if not messagebox.askyesno("Confirmar", f"Archivo de paginación en {d}: {i} MB inicial, {m} MB máximo.\n"
                                   "Tendrás que reiniciar el PC para que se aplique. ¿Continuar?"):
            return
        self.bg(lambda: set_pagefile(d, i, m),
                lambda _: (messagebox.showinfo("Listo", "Cambio guardado. Reinicia el PC para aplicarlo."), self.status.set("Listo")),
                "Aplicando…")

    def do_pf_auto(self):
        if not is_admin():
            messagebox.showwarning("Administrador", "Ejecuta PC Guardian como administrador.")
            return
        self.bg(pagefile_auto,
                lambda _: (messagebox.showinfo("Listo", "Vuelve a gestión automática. Reinicia el PC para aplicarlo."), self.status.set("Listo")),
                "Restaurando…")

    # ---- Limpieza ----
    def build_clean(self):
        f = self.t_clean
        bar = ttk.Frame(f); bar.pack(fill="x", padx=8, pady=6)
        for t, c in (("1) Analizar", self.do_scan_junk), ("2) Limpiar marcados", self.do_clean),
                     ("Vaciar papelera", self.do_bin), ("Limpiar caché DNS", self.do_dns), ("Liberar RAM", self.do_ram)):
            ttk.Button(bar, text=t, command=c).pack(side="left", padx=3)
        self.tr_junk = ttk.Treeview(f, columns=("n", "size"), height=12)
        self.tr_junk.heading("#0", text="Categoría (clic para marcar/desmarcar)"); self.tr_junk.column("#0", width=520)
        self.tr_junk.heading("n", text="Archivos"); self.tr_junk.column("n", width=110)
        self.tr_junk.heading("size", text="Tamaño"); self.tr_junk.column("size", width=130)
        self.tr_junk.pack(fill="both", expand=True, padx=8)
        self.tr_junk.bind("<Button-1>", lambda e: self.toggle(self.tr_junk, e))
        self.lbl_junk = ttk.Label(f, text="Solo se borran temporales y cachés. No toca contraseñas, cookies ni documentos.")
        self.lbl_junk.pack(anchor="w", padx=8, pady=8)
        self.junk = {}

    def do_scan_junk(self):
        self.bg(lambda: scan_junk(self.prog), self.scan_done, "Analizando basura…")

    def scan_done(self, r):
        self.junk = r
        self.tr_junk.delete(*self.tr_junk.get_children())
        for cat, info in r.items():
            self.tr_junk.insert("", "end", text="☑ " + cat, values=(len(info["files"]), human(info["size"])))
        self.lbl_junk.config(text=f"Total recuperable: {human(sum(i['size'] for i in r.values()))}")
        self.status.set("Análisis terminado")

    def do_clean(self):
        items = []
        for it in self.tr_junk.get_children():
            t = self.tr_junk.item(it, "text")
            if t.startswith("☑"):
                items.append((t[2:], self.junk[t[2:]]))
        if not items:
            return
        tot = sum(i["size"] for _, i in items)
        if not messagebox.askyesno("Confirmar", f"Se eliminarán archivos temporales y cachés (~{human(tot)}).\n¿Continuar?"):
            return
        self.bg(lambda: delete_junk(items, self.prog), self.clean_done, "Limpiando…")

    def clean_done(self, r):
        n, freed = r
        self.status.set(f"Limpieza terminada: {n} archivos, {human(freed)} liberados")
        messagebox.showinfo("Listo", f"{n} archivos eliminados.\nEspacio liberado: {human(freed)}\n(Los archivos en uso se omiten.)")
        self.tr_junk.delete(*self.tr_junk.get_children())

    def do_bin(self):
        if messagebox.askyesno("Papelera", "¿Vaciar la Papelera de reciclaje definitivamente?"):
            try:
                ctypes.windll.shell32.SHEmptyRecycleBinW(None, None, 0x7)
                self.status.set("Papelera vaciada")
            except Exception as e:
                messagebox.showerror("Error", str(e))

    def do_dns(self):
        run(["ipconfig", "/flushdns"]); self.status.set("Caché DNS limpiada")

    def do_ram(self):
        before = psutil.virtual_memory().used
        def done(n):
            after = psutil.virtual_memory().used
            self.status.set(f"RAM: {human(max(before - after, 0))} liberados ({n} procesos). El efecto es temporal.")
        self.bg(trim_ram, done, "Liberando RAM…")

    # ---- Duplicados ----
    def build_dup(self):
        f = self.t_dup
        bar = ttk.Frame(f); bar.pack(fill="x", padx=8, pady=6)
        self.var_dir = tk.StringVar(value=os.path.join(os.path.expanduser("~"), "Downloads"))
        ttk.Entry(bar, textvariable=self.var_dir, width=60).pack(side="left")
        ttk.Button(bar, text="Carpeta…", command=lambda: self.var_dir.set(filedialog.askdirectory() or self.var_dir.get())).pack(side="left", padx=4)
        ttk.Label(bar, text="Mín. KB:").pack(side="left")
        self.var_min = tk.IntVar(value=100)
        ttk.Spinbox(bar, from_=1, to=1000000, textvariable=self.var_min, width=8).pack(side="left", padx=4)
        ttk.Button(bar, text="Buscar duplicados", command=self.do_dup).pack(side="left", padx=4)
        ttk.Button(bar, text="Enviar marcados a la Papelera", command=self.do_trash).pack(side="left", padx=4)
        self.tr_dup = ttk.Treeview(f, columns=("size", "path"))
        self.tr_dup.heading("#0", text="Archivo (clic para marcar/desmarcar)"); self.tr_dup.column("#0", width=380)
        self.tr_dup.heading("size", text="Tamaño"); self.tr_dup.column("size", width=100)
        self.tr_dup.heading("path", text="Ruta completa"); self.tr_dup.column("path", width=560)
        self.tr_dup.pack(fill="both", expand=True, padx=8, pady=6)
        self.tr_dup.bind("<Button-1>", lambda e: self.toggle(self.tr_dup, e))
        ttk.Label(f, text="Se conserva la copia más antigua de cada grupo. Lo marcado va a la Papelera (se puede recuperar).").pack(anchor="w", padx=8, pady=4)

    def do_dup(self):
        d = self.var_dir.get()
        if not os.path.isdir(d):
            return messagebox.showwarning("Carpeta", "Elige una carpeta válida.")
        if unsafe_folder(d):
            return messagebox.showwarning("Carpeta", "Por seguridad no se analizan la raíz del disco ni carpetas de Windows/Archivos de programa.")
        self.tr_dup.delete(*self.tr_dup.get_children())
        mk = self.var_min.get()
        self.bg(lambda: find_duplicates(d, mk, self.prog), self.dup_done, "Buscando duplicados…")

    def dup_done(self, groups):
        waste = 0
        for i, (size, files) in enumerate(groups, 1):
            waste += size * (len(files) - 1)
            g = self.tr_dup.insert("", "end", text=f"Grupo {i} · {len(files)} copias", values=(human(size), ""), open=True)
            for j, p in enumerate(files):
                self.tr_dup.insert(g, "end", text=("☐ " if j == 0 else "☑ ") + os.path.basename(p), values=(human(size), p))
        self.status.set(f"{len(groups)} grupos de duplicados · {human(waste)} recuperables")

    def do_trash(self):
        if send2trash is None:
            return messagebox.showerror("Falta módulo", "send2trash no está instalado.")
        sel = []
        for g in self.tr_dup.get_children():
            for c in self.tr_dup.get_children(g):
                if self.tr_dup.item(c, "text").startswith("☑"):
                    sel.append(self.tr_dup.item(c, "values")[1])
        if not sel:
            return
        if not messagebox.askyesno("Confirmar", f"¿Enviar {len(sel)} archivo(s) a la Papelera?"):
            return
        ok = 0
        for p in sel:
            try:
                send2trash(os.path.abspath(p)); ok += 1
            except Exception:
                pass
        self.status.set(f"{ok} archivo(s) enviados a la Papelera")
        self.do_dup()


    # ---- Video / GPU ----
    def build_gpu(self):
        f = self.t_gpu
        self.var_game = tk.StringVar()
        self.gfix = {}
        self.watch_stop = None
        r1 = ttk.Frame(f); r1.pack(fill="x", padx=8, pady=(8, 2))
        ttk.Label(r1, text="Juego / programa (.exe):").pack(side="left")
        ttk.Entry(r1, textvariable=self.var_game, width=62).pack(side="left", padx=4)
        ttk.Button(r1, text="Buscar PES 2013", command=self.gpu_find).pack(side="left", padx=2)
        ttk.Button(r1, text="Elegir .exe…", command=self.gpu_pick).pack(side="left", padx=2)
        r2 = ttk.Frame(f); r2.pack(fill="x", padx=8, pady=4)
        for t, c in (("1) Diagnosticar video", self.gpu_diag), ("2) Corregir seleccionado", self.gpu_fix_selected),
                     ("Corregir todo lo automático", self.gpu_fix_all), ("3) Vigilar juego", self.gpu_watch),
                     ("Quitar asignación de GPU", self.gpu_unset)):
            ttk.Button(r2, text=t, command=c).pack(side="left", padx=3)
        cols = [("lvl", "Estado", 70), ("title", "Hallazgo", 470), ("action", "Acción recomendada", 440), ("auto", "Auto", 80)]
        self.tr_gpu = ttk.Treeview(f, columns=[c[0] for c in cols], show="headings", height=11)
        for c, t, w in cols:
            self.tr_gpu.heading(c, text=t); self.tr_gpu.column(c, width=w)
        for tag, color in (("ALTA", "#c62828"), ("MEDIA", "#e65100"), ("INFO", "#1565c0"), ("OK", "#2e7d32")):
            self.tr_gpu.tag_configure(tag, foreground=color)
        self.tr_gpu.pack(fill="both", expand=True, padx=8, pady=6)
        self.tr_gpu.bind("<<TreeviewSelect>>", self.gpu_sel)
        self.log_gpu = self.make_text(f, 9); self.log_gpu.pack(fill="x", padx=8, pady=(0, 8))
        self.say(self.log_gpu, "H", "Pasos: 1) Buscar el juego · 2) Diagnosticar · 3) Corregir · 4) Vigilar juego y abrirlo para comprobar.")

    def gpu_find(self):
        def done(found):
            if found:
                self.var_game.set(found[0])
                self.status.set(f"Encontrado: {found[0]}")
            else:
                messagebox.showinfo("No encontrado", "No encontré PES 2013 automáticamente. Usa «Elegir .exe…» y selecciona pes2013.exe.")
        self.bg(find_pes, done, "Buscando PES 2013…")

    def gpu_pick(self):
        p = filedialog.askopenfilename(title="Elige el .exe del juego", filetypes=[("Programa", "*.exe")])
        if p:
            self.var_game.set(os.path.normpath(p))

    def gpu_diag(self):
        exe = self.var_game.get().strip()
        self.bg(lambda: gpu_diagnose(exe, self.prog), self.gpu_diag_done, "Diagnosticando video…")

    def gpu_diag_done(self, F):
        self.tr_gpu.delete(*self.tr_gpu.get_children()); self.gfix = {}
        order = {"ALTA": 0, "MEDIA": 1, "INFO": 2, "OK": 3}
        for f in sorted(F, key=lambda x: order[x["level"]]):
            auto = "Sí" if f["fix"] in AUTO_FIXES else ("Abre web" if f["fix"] else ("Manual" if f["action"] else ""))
            iid = self.tr_gpu.insert("", "end", values=(f["level"], f["title"], f["action"], auto), tags=(f["level"],))
            self.gfix[iid] = (f["fix"], f["data"], f)
        n = sum(1 for f in F if f["level"] in ("ALTA", "MEDIA"))
        self.status.set(f"Diagnóstico de video terminado: {n} problema(s) detectado(s)")

    def gpu_sel(self, _ev=None):
        sel = self.tr_gpu.selection()
        if not sel or sel[0] not in self.gfix:
            return
        f = self.gfix[sel[0]][2]
        self.log_gpu.delete("1.0", "end")
        self.say(self.log_gpu, f["level"], f["title"])
        if f["action"]:
            self.say(self.log_gpu, "H", "Qué hacer: " + f["action"])

    def gpu_fix_selected(self):
        sel = self.tr_gpu.selection()
        if not sel:
            return messagebox.showinfo("Selecciona", "Elige una fila de la tabla.")
        fix, data, f = self.gfix[sel[0]]
        if fix in AUTO_FIXES:
            self.run_fixes([(fix, data)])
        elif fix:
            open_fix(fix)
        else:
            messagebox.showinfo("Acción manual", f["action"] or "Esta fila es informativa.")

    def gpu_fix_all(self):
        todo, seen = [], set()
        for fix, data, f in self.gfix.values():
            if fix in AUTO_FIXES and f["level"] in ("ALTA", "MEDIA") and (fix, data) not in seen:
                seen.add((fix, data)); todo.append((fix, data))
        if not todo:
            return messagebox.showinfo("Nada que corregir", "No hay correcciones automáticas pendientes. Ejecuta primero el diagnóstico.")
        names = {"gpu_pref": "• Asignar la GPU NVIDIA a los .exe del juego", "plan": "• Plan de energía «Alto rendimiento»",
                 "enable_nv": "• Habilitar la tarjeta NVIDIA"}
        if messagebox.askyesno("Confirmar", "Se aplicará:\n" + "\n".join(names[f] for f, _ in todo) + "\n\n¿Continuar?"):
            self.run_fixes(todo)

    def run_fixes(self, todo):
        exe = self.var_game.get().strip()

        def done(msgs):
            self.log_gpu.delete("1.0", "end")
            for m in msgs:
                self.say(self.log_gpu, "OK", m)
            self.say(self.log_gpu, "H", "Ahora CIERRA el juego por completo y ábrelo de nuevo. Luego usa «Vigilar juego» para comprobar que usa la NVIDIA.")
            self.gpu_diag()
        self.bg(lambda: [apply_fix(fx, d, exe) for fx, d in todo], done, "Aplicando correcciones…")

    def gpu_unset(self):
        exe = self.var_game.get().strip()
        if not exe or not os.path.isfile(exe):
            return messagebox.showinfo("Elige el juego", "Selecciona primero el .exe.")
        n = sum(1 for e in game_exes(os.path.dirname(exe)) + [os.path.normpath(exe)] if del_gpu_pref(e))
        messagebox.showinfo("Listo", f"Se quitó la asignación de GPU de {n} programa(s). Windows vuelve a decidir solo.")

    def gpu_watch(self):
        exe = self.var_game.get().strip()
        if not exe:
            return messagebox.showinfo("Elige el juego", "Primero busca o elige el .exe del juego.")
        if self.watch_stop and not self.watch_stop.is_set():
            self.watch_stop.set(); self.status.set("Vigilancia cancelada"); return
        stop = threading.Event(); self.watch_stop = stop
        name = os.path.basename(exe)
        self.log_gpu.delete("1.0", "end")
        self.say(self.log_gpu, "H", f"Vigilando {name} (máx. 10 min). Abre el juego y llega al menú; el resultado aparecerá aquí. "
                                    "Pulsa de nuevo «Vigilar juego» para cancelar.")
        self.bg(lambda: watch_game(name, stop, self.prog), self.watch_done, "Vigilando…")

    def watch_done(self, r):
        self.watch_stop = None
        if r is None:
            self.status.set("Vigilancia terminada sin resultado"); return
        for n in r["notes"]:
            self.say(self.log_gpu, "INFO", n)
        if r["verdict"] == "nvidia":
            self.say(self.log_gpu, "OK", "El juego USA la NVIDIA ✓")
            self.say(self.log_gpu, "H", "Si antes no podías elegir calidad alta: cierra el juego, abre su configuración (settings.exe) "
                                        "de nuevo y revisa las opciones; ahora debería detectar la NVIDIA.")
        elif r["verdict"] == "intel":
            self.say(self.log_gpu, "ALTA", "El juego está usando la gráfica INTEGRADA, no la NVIDIA.")
            self.say(self.log_gpu, "H", "Haz: «Corregir todo lo automático», cierra y abre el juego, y vuelve a vigilar.\n"
                                        "Si sigue igual, ajusta el Panel de control de NVIDIA a mano:\n"
                                        "  1) Clic derecho en el escritorio › Panel de control de NVIDIA\n"
                                        "  2) Administrar configuración 3D › Configuración de programa › Agregar pes2013.exe (y settings.exe)\n"
                                        "  3) «Procesador de gráficos preferido» = Procesador NVIDIA de alto rendimiento › Aplicar")
        elif r["verdict"] == "closed":
            self.say(self.log_gpu, "INFO", "El juego se cerró antes de medir. Inténtalo de nuevo y espera en el menú ~30 s.")
        else:
            self.say(self.log_gpu, "INFO", "No se pudo determinar con certeza qué GPU usa. Abre el Administrador de tareas › Rendimiento "
                                           "y mira cuál GPU (0 o 1) tiene carga mientras juegas.")
        self.status.set("Vigilancia terminada")


if __name__ == "__main__":
    App().mainloop()
