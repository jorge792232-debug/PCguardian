# PC Guardian
Red (equipos, ARP spoofing, puertos, conexiones, firewall/hosts/proxy), diagnóstico, arranque, limpieza, duplicados, **Protección** (endurecimiento de Windows con un clic, reversible) y **Memoria** (estado de la RAM y archivo de paginación).
Compilar: sube estos archivos a un repositorio de GitHub (build-exe.yml en .github/workflows/) y descarga PCGuardian-exe desde Actions > Artifacts. Descomprime la carpeta completa y abre PCGuardian.exe (no lo separes de su carpeta _internal).
Ejecutar sin compilar: pip install psutil send2trash && python pc_guardian.py (como administrador).
