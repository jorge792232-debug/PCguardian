# PC Guardian v3
Red (equipos, ARP spoofing, puertos, conexiones, firewall/hosts/proxy), diagnóstico, Video/GPU (NVIDIA vs integrada, corrección automática),
arranque, limpieza, duplicados, **Protección** (endurecimiento de Windows con un clic, reversible) y **Memoria** (estado de la RAM y archivo de paginación).
Compilar: sube estos archivos a un repositorio de GitHub (build-exe.yml dentro de .github/workflows/) y descarga PCGuardian-exe desde Actions > Artifacts.
Descomprime la carpeta completa y abre PCGuardian.exe sin separarlo de su carpeta _internal.
Ejecutar sin compilar: pip install psutil send2trash && python pc_guardian.py (como administrador).
