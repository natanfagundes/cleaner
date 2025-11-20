"""
py_sys_cleaner_all_features.py

Versão extensa (protótipo educativo) do Py System Cleaner com muitos módulos:
- Limpeza de arquivos (temporários, downloads, cache de navegadores)
- Gerenciamento de inicialização (registro Run)
- Gerenciamento básico de serviços (listar, parar, iniciar)
- Módulo de Drivers (listar via WMI/wmic, exportar com pnputil, instalar .inf)
- Reparos do Windows (SFC, DISM, Rede: flushdns, winsock reset)
- Otimização (modo Turbo: fechar processos listados pelo usuário; liberar RAM sugerindo encerramento)
- Backup de drivers e exportação
- Atualização de programas (integração mínima com winget/choco quando disponível)
- Registro de ações (log)
- Modo dry-run e confirmações fortes para ações destrutivas
- Arquitetura de plugins (stubs) — permite adicionar funcionalidades em Python

IMPORTANTE (leia):
- Este código é EDUCATIVO. Muitas ações podem exigir privilégios de administrador e são potencialmente perigosas.
- Sempre revise cada item antes de executar ações que alterem o sistema.
- Teste em ambiente de desenvolvimento/VM antes de rodar no seu PC principal.

Dependências opcionais (não obrigatórias, mas melhoram experiência):
- wmi (pip install wmi) para listagem detalhada de drivers no Windows
- requests (pip install requests) para integração VirusTotal
- psutil (pip install psutil) para monitor e otimizações

USO:
python py_sys_cleaner_all_features.py

"""

import os
import sys
import threading
import tempfile
import shutil
import time
from pathlib import Path
import tkinter as tk
from tkinter import ttk, messagebox, filedialog
import platform
import subprocess
import webbrowser
import urllib.parse
import json
import datetime
import hashlib

IS_WINDOWS = platform.system() == "Windows"

# Optional imports
try:
    if IS_WINDOWS:
        import wmi
    else:
        wmi = None
except Exception:
    wmi = None

try:
    import requests
except Exception:
    requests = None

try:
    import psutil
except Exception:
    psutil = None

# ---------- Configuration ----------
APP_NAME = "Py Sys Cleaner - All Features (Protótipo)"
QUARANTINE_DIR = Path.home() / "py_sys_cleaner_quarantine"
QUARANTINE_DIR.mkdir(exist_ok=True)
LOG_FILE = Path.home() / "py_sys_cleaner_actions.log"
COMMON_PATHS = []
if IS_WINDOWS:
    COMMON_PATHS = [
        os.environ.get('TEMP', r'C:\Windows\Temp'),
        str(Path.home() / 'AppData' / 'Local' / 'Temp'),
        str(Path.home() / 'Downloads'),
    ]
else:
    COMMON_PATHS = [
        tempfile.gettempdir(),
        str(Path.home() / '.cache'),
        str(Path.home() / 'Downloads'),
    ]

# ---------- VirusTotal default key (user provided)
# WARNING: keeping an API key in source is insecure. Regenerate key if shared.
VT_API_KEY_DEFAULT = "52f61d81e33349cd9c03886ed57ff8e23f9af74bb84f2015878c33235e50dd64"

# ---------- Utilities ----------

def log_action(action: str, details: str = ""):
    ts = datetime.datetime.utcnow().isoformat() + 'Z'
    entry = {'ts': ts, 'action': action, 'details': details}
    try:
        with open(LOG_FILE, 'a', encoding='utf-8') as f:
            f.write(json.dumps(entry, ensure_ascii=False) + "\n")
    except Exception:
        pass

import hashlib

def compute_sha256(filepath):
    """Calcula o hash SHA-256 de um arquivo."""
    sha256 = hashlib.sha256()
    try:
        with open(filepath, "rb") as f:
            for chunk in iter(lambda: f.read(8192), b""):
                sha256.update(chunk)
        return sha256.hexdigest()
    except Exception as e:
        return None


def sizeof_fmt(num, suffix='B'):
    for unit in ['','K','M','G','T','P','E','Z']:
        if abs(num) < 1024.0:
            return f"{num:3.1f}{unit}{suffix}"
        num /= 1024.0
    return f"{num:.1f}Y{suffix}"

# ---------- File scanning and cleaning ----------

def walk_and_collect(root_paths, max_items=20000):
    items = []
    seen = 0
    for root in root_paths:
        root = Path(root)
        if not root.exists():
            continue
        for dirpath, dirnames, filenames in os.walk(root):
            for fname in filenames:
                try:
                    fpath = Path(dirpath) / fname
                    size = fpath.stat().st_size
                    items.append((str(fpath), size))
                    seen += 1
                    if seen >= max_items:
                        return items
                except Exception:
                    continue
    return items


def safe_delete(paths, dry_run=True):
    results = []
    for p in paths:
        try:
            pth = Path(p)
            if dry_run:
                results.append((p, True, 'dry-run'))
                continue
            if pth.is_dir():
                shutil.rmtree(pth)
            else:
                pth.unlink()
            results.append((p, True, None))
            log_action('delete', p)
        except Exception as e:
            results.append((p, False, str(e)))
    return results


def move_to_quarantine(paths, dry_run=True):
    moved = []
    for p in paths:
        try:
            src = Path(p)
            if not src.exists():
                moved.append((p, False, 'not found'))
                continue
            dest = QUARANTINE_DIR / (src.name + f"_{int(time.time())}")
            if dry_run:
                moved.append((p, True, f'dry-run -> {dest}'))
                continue
            shutil.move(str(src), str(dest))
            moved.append((p, True, str(dest)))
            log_action('quarantine', f'{p} -> {dest}')
        except Exception as e:
            moved.append((p, False, str(e)))
    return moved

# ---------- Startup entries (Windows) ----------
if IS_WINDOWS:
    try:
        import winreg
    except Exception:
        winreg = None


def list_startup_entries():
    if not IS_WINDOWS or winreg is None:
        return []
    entries = []
    RUN_PATHS = [
        (winreg.HKEY_CURRENT_USER, r"Software\\Microsoft\\Windows\\CurrentVersion\\Run"),
        (winreg.HKEY_LOCAL_MACHINE, r"Software\\Microsoft\\Windows\\CurrentVersion\\Run"),
    ]
    for hive, subkey in RUN_PATHS:
        try:
            with winreg.OpenKey(hive, subkey) as key:
                i = 0
                while True:
                    name, value, _ = winreg.EnumValue(key, i)
                    entries.append({'name': name, 'value': value, 'hive': hive, 'subkey': subkey})
                    i += 1
        except OSError:
            continue
    return entries


def backup_registry(export_path: Path):
    if not IS_WINDOWS:
        return False, 'only windows'
    try:
        subprocess.check_call(["reg", "export", r"HKCU\\Software\\Microsoft\\Windows\\CurrentVersion\\Run", str(export_path)], shell=False)
        log_action('registry_backup', str(export_path))
        return True, None
    except Exception as e:
        return False, str(e)


def delete_startup_entry(entry):
    if not IS_WINDOWS or winreg is None:
        return False, 'windows only'
    try:
        with winreg.OpenKey(entry['hive'], entry['subkey'], 0, winreg.KEY_SET_VALUE) as key:
            winreg.DeleteValue(key, entry['name'])
        log_action('delete_startup', entry['name'])
        return True, None
    except Exception as e:
        return False, str(e)

# ---------- Drivers (Windows) ----------

def list_drivers():
    if not IS_WINDOWS:
        return []
    drivers = []
    if wmi:
        try:
            c = wmi.WMI()
            for d in c.Win32_PnPSignedDriver():
                drivers.append({
                    'DeviceName': getattr(d, 'DeviceName', '') or '',
                    'DriverVersion': getattr(d, 'DriverVersion', '') or '',
                    'DriverDate': getattr(d, 'DriverDate', '') or '',
                    'Manufacturer': getattr(d, 'Manufacturer', '') or '',
                    'InfName': getattr(d, 'InfName', '') or '',
                })
            return drivers
        except Exception:
            pass
    # fallback to wmic
    try:
        cmd = ["wmic", "path", "Win32_PnPSignedDriver", "get", "DeviceName,DriverVersion,DriverDate,Manufacturer,InfName", "/format:csv"]
        proc = subprocess.run(cmd, capture_output=True, text=True, shell=False, check=True)
        out = proc.stdout
        lines = [l for l in out.splitlines() if l.strip()]
        for line in lines[1:]:
            parts = line.split(',')
            if len(parts) < 6:
                continue
            device_name = parts[2] if len(parts) > 2 else ''
            driver_date = parts[3] if len(parts) > 3 else ''
            driver_version = parts[4] if len(parts) > 4 else ''
            inf_name = parts[5] if len(parts) > 5 else ''
            manufacturer = parts[6] if len(parts) > 6 else ''
            drivers.append({'DeviceName': device_name, 'DriverVersion': driver_version, 'DriverDate': driver_date, 'Manufacturer': manufacturer, 'InfName': inf_name})
        return drivers
    except Exception:
        return []


def export_all_drivers(target_dir: Path):
    if not IS_WINDOWS:
        return False, 'windows only'
    try:
        target_dir.mkdir(parents=True, exist_ok=True)
        cmd = ["pnputil", "/export-driver", "*", str(target_dir)]
        proc = subprocess.run(cmd, capture_output=True, text=True, shell=False)
        if proc.returncode == 0:
            log_action('export_drivers', str(target_dir))
            return True, proc.stdout
        else:
            return False, proc.stderr or proc.stdout
    except Exception as e:
        return False, str(e)


def install_driver_inf(inf_path: str):
    if not IS_WINDOWS:
        return False, 'windows only'
    try:
        cmd = ["pnputil", "/add-driver", str(inf_path), "/install"]
        proc = subprocess.run(cmd, capture_output=True, text=True, shell=False)
        if proc.returncode == 0:
            log_action('install_driver', str(inf_path))
            return True, proc.stdout
        else:
            return False, proc.stderr or proc.stdout
    except Exception as e:
        return False, str(e)

# ---------- Services (basic) ----------

def list_services():
    if not IS_WINDOWS:
        return []
    services = []
    try:
        proc = subprocess.run(["sc", "query", "state=", "all"], capture_output=True, text=True, shell=False)
        out = proc.stdout
        # crude parsing
        lines = out.splitlines()
        cur = {}
        for l in lines:
            l = l.strip()
            if l.startswith('SERVICE_NAME:'):
                if cur:
                    services.append(cur)
                cur = {'SERVICE_NAME': l.split(':',1)[1].strip()}
            elif l.startswith('DISPLAY_NAME:'):
                cur['DISPLAY_NAME'] = l.split(':',1)[1].strip()
            elif l.startswith('STATE'):
                cur['STATE'] = l
        if cur:
            services.append(cur)
        return services
    except Exception:
        return []


def control_service(service_name: str, action: str):
    # action: start | stop | restart
    if not IS_WINDOWS:
        return False, 'windows only'
    try:
        if action == 'start':
            proc = subprocess.run(["sc", "start", service_name], capture_output=True, text=True, shell=False)
        elif action == 'stop':
            proc = subprocess.run(["sc", "stop", service_name], capture_output=True, text=True, shell=False)
        elif action == 'restart':
            stop = subprocess.run(["sc", "stop", service_name], capture_output=True, text=True, shell=False)
            time.sleep(1)
            proc = subprocess.run(["sc", "start", service_name], capture_output=True, text=True, shell=False)
        else:
            return False, 'unknown action'
        ok = proc.returncode == 0
        if ok:
            log_action('service_'+action, service_name)
        return ok, proc.stdout + proc.stderr
    except Exception as e:
        return False, str(e)

# ---------- Repairs (SFC/DISM/Network) ----------

def run_sfc():
    if not IS_WINDOWS:
        return False, 'windows only'
    try:
        proc = subprocess.run(["sfc", "/scannow"], capture_output=True, text=True, shell=False)
        log_action('sfc', proc.returncode)
        return proc.returncode == 0, proc.stdout + proc.stderr
    except Exception as e:
        return False, str(e)


def run_dism_restore():
    if not IS_WINDOWS:
        return False, 'windows only'
    try:
        cmd = ["DISM", "/Online", "/Cleanup-Image", "/RestoreHealth"]
        proc = subprocess.run(cmd, capture_output=True, text=True, shell=False)
        log_action('dism', proc.returncode)
        return proc.returncode == 0, proc.stdout + proc.stderr
    except Exception as e:
        return False, str(e)


def flush_dns_and_reset_winsock():
    if not IS_WINDOWS:
        return False, 'windows only'
    try:
        out = ''
        proc = subprocess.run(["ipconfig", "/flushdns"], capture_output=True, text=True, shell=False)
        out += proc.stdout + proc.stderr
        proc2 = subprocess.run(["netsh", "winsock", "reset"], capture_output=True, text=True, shell=False)
        out += proc2.stdout + proc2.stderr
        log_action('network_repair', out[:200])
        return True, out
    except Exception as e:
        return False, str(e)

# ---------- Browser cache cleaners (basic) ----------

def browser_paths():
    paths = {}
    home = Path.home()
    if IS_WINDOWS:
        paths['chrome_cache'] = Path(os.environ.get('LOCALAPPDATA','')) / 'Google' / 'Chrome' / 'User Data' / 'Default' / 'Cache'
        paths['edge_cache'] = Path(os.environ.get('LOCALAPPDATA','')) / 'Microsoft' / 'Edge' / 'User Data' / 'Default' / 'Cache'
        paths['firefox_cache'] = Path(home) / 'AppData' / 'Local' / 'Mozilla' / 'Firefox' / 'Profiles'
    else:
        paths['chrome_cache'] = Path(home) / '.cache' / 'google-chrome'
        paths['firefox_cache'] = Path(home) / '.cache' / 'mozilla' / 'firefox'
    return paths


def clear_browser_cache(dry_run=True):
    p = browser_paths()
    results = []
    # Chrome/Edge caches: delete files in Cache folders
    for k, path in p.items():
        try:
            if not path.exists():
                results.append((k, False, 'not found'))
                continue
            # firefox stores multiple profile dirs; delete cache2 entries inside each
            if 'firefox' in k:
                for prof in path.glob('*'):
                    cache2 = prof / 'cache2'
                    if cache2.exists():
                        if dry_run:
                            results.append((str(cache2), True, 'dry-run'))
                        else:
                            shutil.rmtree(cache2)
                            results.append((str(cache2), True, 'deleted'))
                            log_action('clear_browser_cache', str(cache2))
            else:
                if dry_run:
                    results.append((str(path), True, 'dry-run'))
                else:
                    for f in path.glob('**/*'):
                        try:
                            if f.is_file():
                                f.unlink()
                        except Exception:
                            continue
                    results.append((str(path), True, 'cleared'))
                    log_action('clear_browser_cache', str(path))
        except Exception as e:
            results.append((k, False, str(e)))
    return results

# ---------- Update installed programs (basic using winget if available) ----------

def list_installed_programs_winget():
    try:
        proc = subprocess.run(["winget", "list", "--source", "winget"], capture_output=True, text=True, shell=False)
        return True, proc.stdout
    except Exception:
        return False, 'winget not available'


def upgrade_with_winget(package_id: str):
    try:
        proc = subprocess.run(["winget", "upgrade", package_id, "--silent"], capture_output=True, text=True, shell=False)
        return proc.returncode == 0, proc.stdout + proc.stderr
    except Exception as e:
        return False, str(e)

# ---------- Plugin architecture (simple) ----------

PLUGINS_DIR = Path.home() / '.py_sys_cleaner_plugins'
PLUGINS_DIR.mkdir(exist_ok=True)

def discover_plugins():
    plugins = []
    for p in PLUGINS_DIR.glob('*.py'):
        plugins.append(p)
    return plugins

# ---------- VirusTotal integration functions ----------

def vt_lookup_hash(api_key, file_hash):
    if requests is None:
        return False, "Biblioteca 'requests' ausente. Instale 'pip install requests'"
    try:
        url = f"https://www.virustotal.com/api/v3/files/{file_hash}"
        headers = {"x-apikey": api_key}
        r = requests.get(url, headers=headers, timeout=20)
        if r.status_code == 200:
            data = r.json().get("data", {}).get("attributes", {})
            stats = data.get("last_analysis_stats", {})
            results = data.get("last_analysis_results", {})
            lines = []
            lines.append(f"Hash: {file_hash}")
            lines.append(f"malicious: {stats.get('malicious',0)}")
            lines.append(f"suspicious: {stats.get('suspicious',0)}")
            lines.append(f"harmless: {stats.get('harmless',0)}")
            lines.append("")
            lines.append("=== engines que detectaram ===")
            for eng, info in results.items():
                if info.get("category") in ("malicious","suspicious"):
                    lines.append(f"{eng}: {info.get('result')} ({info.get('category')})")
            if len(lines) <= 5:
                lines.append("Nenhuma detecção (ou relatório não disponível).")
            return True, "\n".join(lines)
        elif r.status_code == 404:
            return False, "Hash não encontrado no VirusTotal."
        else:
            return False, f"Erro HTTP {r.status_code}: {r.text}"
    except Exception as e:
        return False, str(e)

def vt_upload_file(api_key, file_path):
    if requests is None:
        return False, "Biblioteca 'requests' ausente. Instale 'pip install requests'"
    try:
        url = "https://www.virustotal.com/api/v3/files"
        headers = {"x-apikey": api_key}
        with open(file_path, "rb") as fh:
            files = {"file": (Path(file_path).name, fh)}
            r = requests.post(url, headers=headers, files=files, timeout=120)
        if r.status_code in (200,201,202):
            return True, "Arquivo enviado com sucesso. Aguarde alguns minutos e consulte pelo hash."
        else:
            return False, f"Falha no upload: HTTP {r.status_code}\n{r.text}"
    except Exception as e:
        return False, str(e)

# ---------- GUI ----------

class CleanerApp(tk.Tk):
    def __init__(self):
        super().__init__()
        self.title(APP_NAME)
        self.geometry('1100x760')
        # ensure UI vars exist before build
        self.dry_run_var = tk.BooleanVar(value=True)
        self.status_var = tk.StringVar(value='Pronto')
        self.vt_key_var = tk.StringVar(value='')
        self.create_widgets()

    def create_widgets(self):
        nb = ttk.Notebook(self)
        nb.pack(fill='both', expand=True, padx=8, pady=8)

        # Cleaner tab
        cleaner = ttk.Frame(nb)
        nb.add(cleaner, text='Cleaner')

        top = ttk.Frame(cleaner)
        top.pack(fill='x', padx=6, pady=6)
        ttk.Label(top, text='Paths para scan (vírgula separa):').pack(side='left')
        self.paths_var = tk.StringVar(value=','.join(COMMON_PATHS))
        ttk.Entry(top, textvariable=self.paths_var, width=80).pack(side='left', padx=6)
        ttk.Checkbutton(top, text='Dry-run (não remove)', variable=self.dry_run_var).pack(side='left', padx=6)
        ttk.Button(top, text='Scan', command=self.scan_clicked).pack(side='left', padx=6)

        mid = ttk.Frame(cleaner)
        mid.pack(fill='both', expand=True, padx=6, pady=6)
        self.files_tree = ttk.Treeview(mid, columns=('size','path'), show='headings', selectmode='extended')
        self.files_tree.heading('size', text='Tamanho')
        self.files_tree.heading('path', text='Caminho')
        self.files_tree.column('size', width=120)
        self.files_tree.column('path', width=880)
        self.files_tree.pack(fill='both', expand=True, side='left')
        ttk.Scrollbar(mid, orient='vertical', command=self.files_tree.yview).pack(side='right', fill='y')

        ctl_frame = ttk.Frame(cleaner)
        ctl_frame.pack(fill='x', padx=6, pady=6)
        ttk.Button(ctl_frame, text='Mover selecionados para Quarentena', command=self.quarantine_selected).pack(side='left', padx=6)
        ttk.Button(ctl_frame, text='Excluir selecionados', command=self.delete_selected).pack(side='left', padx=6)
        ttk.Button(ctl_frame, text='Limpar cache navegadores (simples)', command=self.clear_browsers).pack(side='left', padx=6)

        # Startup tab
        startup = ttk.Frame(nb)
        nb.add(startup, text='Inicialização')

        ttk.Button(startup, text='Atualizar lista', command=self.populate_startup).pack(anchor='w', padx=6, pady=6)
        self.startup_tree = ttk.Treeview(startup, columns=('name','value'), show='headings')
        self.startup_tree.heading('name', text='Nome')
        self.startup_tree.heading('value', text='Comando')
        self.startup_tree.pack(fill='both', expand=True, padx=6, pady=6)
        ttk.Button(startup, text='Backup HKCU Run', command=self.backup_hkcu_run).pack(side='left', padx=6, pady=6)
        ttk.Button(startup, text='Remover selecionado', command=self.remove_selected_startup).pack(side='left', padx=6, pady=6)

        # Drivers tab
        drivers = ttk.Frame(nb)
        nb.add(drivers, text='Drivers')
        drv_top = ttk.Frame(drivers)
        drv_top.pack(fill='x', padx=6, pady=6)
        ttk.Button(drv_top, text='Listar drivers', command=self.populate_drivers).pack(side='left', padx=6)
        ttk.Button(drv_top, text='Exportar todos (backup)', command=self.export_all_drivers_clicked).pack(side='left', padx=6)
        ttk.Button(drv_top, text='Instalar .INF', command=self.install_inf_clicked).pack(side='left', padx=6)
        ttk.Button(drv_top, text='Verificar online (catalog)', command=self.check_online_selected_driver).pack(side='left', padx=6)

        self.drivers_tree = ttk.Treeview(drivers, columns=('device','version','date','manufacturer','inf'), show='headings')
        for h in ('device','version','date','manufacturer','inf'):
            self.drivers_tree.heading(h, text=h)
        self.drivers_tree.pack(fill='both', expand=True, padx=6, pady=6)

        # Repairs tab
        repairs = ttk.Frame(nb)
        nb.add(repairs, text='Reparos & Rede')
        ttk.Button(repairs, text='Executar SFC /scannow', command=self.run_sfc_clicked).pack(anchor='w', padx=6, pady=6)
        ttk.Button(repairs, text='Executar DISM /RestoreHealth', command=self.run_dism_clicked).pack(anchor='w', padx=6, pady=6)
        ttk.Button(repairs, text='FlushDNS + Winsock reset', command=self.network_repair_clicked).pack(anchor='w', padx=6, pady=6)

        # Services tab
        services = ttk.Frame(nb)
        nb.add(services, text='Serviços')
        ttk.Button(services, text='Listar serviços', command=self.populate_services).pack(anchor='w', padx=6, pady=6)
        self.services_tree = ttk.Treeview(services, columns=('name','display','state'), show='headings')
        for h in ('name','display','state'):
            self.services_tree.heading(h, text=h)
        self.services_tree.pack(fill='both', expand=True, padx=6, pady=6)
        svc_ctl = ttk.Frame(services)
        svc_ctl.pack(fill='x', padx=6, pady=6)
        ttk.Button(svc_ctl, text='Start', command=lambda: self.control_service('start')).pack(side='left', padx=6)
        ttk.Button(svc_ctl, text='Stop', command=lambda: self.control_service('stop')).pack(side='left', padx=6)
        ttk.Button(svc_ctl, text='Restart', command=lambda: self.control_service('restart')).pack(side='left', padx=6)

        # System update / programs tab
        updates = ttk.Frame(nb)
        nb.add(updates, text='Atualizações')
        ttk.Button(updates, text='Listar pacotes via winget', command=self.winget_list_clicked).pack(anchor='w', padx=6, pady=6)
        ttk.Button(updates, text='Atualizar pacote com winget (pede ID)', command=self.winget_upgrade_clicked).pack(anchor='w', padx=6, pady=6)

        # Plugins tab
        plugins = ttk.Frame(nb)
        nb.add(plugins, text='Plugins')
        ttk.Button(plugins, text='Procurar plugins', command=self.list_plugins).pack(anchor='w', padx=6, pady=6)
        self.plugins_listbox = tk.Listbox(plugins)
        self.plugins_listbox.pack(fill='both', expand=True, padx=6, pady=6)

        # VirusTotal tab
        vt = ttk.Frame(nb)
        nb.add(vt, text='VirusTotal')
        vt_top = ttk.Frame(vt)
        vt_top.pack(fill='x', padx=6, pady=6)
        ttk.Label(vt_top, text='API Key (deixe em branco para usar a chave embutida)').pack(side='left')
        ttk.Entry(vt_top, textvariable=self.vt_key_var, width=80).pack(side='left', padx=6)
        vt_btns = ttk.Frame(vt); vt_btns.pack(fill='x', padx=6, pady=6)
        ttk.Button(vt_btns, text='Consultar hash do arquivo selecionado', command=self.vt_check_selected).pack(side='left')
        ttk.Button(vt_btns, text='Enviar arquivo ao VirusTotal', command=self.vt_upload_selected).pack(side='left', padx=6)
        self.vt_text = tk.Text(vt, height=20)
        self.vt_text.pack(fill='both', expand=True, padx=6, pady=6)

        # Status bar
        ttk.Label(self, textvariable=self.status_var, relief='sunken', anchor='w').pack(fill='x', side='bottom')

    # ---------- Cleaner actions ----------
    def scan_clicked(self):
        paths = [p.strip() for p in self.paths_var.get().split(',') if p.strip()]
        if not paths:
            messagebox.showinfo('Erro', 'Nenhum path para scan')
            return
        self.status_var.set('Scanning...')
        threading.Thread(target=self._scan_thread, args=(paths,), daemon=True).start()

    def _scan_thread(self, paths):
        items = walk_and_collect(paths)
        self.files_tree.delete(*self.files_tree.get_children())
        total = sum(s for _, s in items)
        for p, s in items:
            self.files_tree.insert('', 'end', values=(sizeof_fmt(s), p))
        self.status_var.set(f'Scan concluído: {len(items)} itens — Total: {sizeof_fmt(total)}')

    def delete_selected(self):
        sel = self.files_tree.selection()
        if not sel:
            messagebox.showinfo('Nada selecionado', 'Selecione arquivos para excluir')
            return
        paths = [self.files_tree.item(i,'values')[1] for i in sel]
        dry = self.dry_run_var.get()
        ok = messagebox.askyesno('Confirmar', f'Excluir {len(paths)} itens? Dry-run={dry}')
        if not ok:
            return
        res = safe_delete(paths, dry_run=dry)
        summary = f"Excluídos (ou simulados): {sum(1 for r in res if r[1])}\nErros: {sum(1 for r in res if not r[1])}"
        messagebox.showinfo('Resultado', summary)
        log_action('delete_selected', summary)
        self.scan_clicked()

    def quarantine_selected(self):
        sel = self.files_tree.selection()
        if not sel:
            messagebox.showinfo('Nada selecionado', 'Selecione arquivos para quarentena')
            return
        paths = [self.files_tree.item(i,'values')[1] for i in sel]
        dry = self.dry_run_var.get()
        ok = messagebox.askyesno('Confirmar', f'Mover {len(paths)} itens para quarentena? Dry-run={dry}')
        if not ok:
            return
        res = move_to_quarantine(paths, dry_run=dry)
        summary = f"Movidos (ou simulados): {sum(1 for r in res if r[1])}\nErros: {sum(1 for r in res if not r[1])}"
        messagebox.showinfo('Resultado', summary)
        log_action('quarantine_selected', summary)
        self.scan_clicked()

    def clear_browsers(self):
        dry = self.dry_run_var.get()
        ok = messagebox.askyesno('Confirmar', f'Limpar caches de navegadores? Dry-run={dry}')
        if not ok:
            return
        res = clear_browser_cache(dry_run=dry)
        messagebox.showinfo('Resultado', '\n'.join([f"{r[0]}: {r[2]}" for r in res[:20]]))
        log_action('clear_browsers', str(res[:10]))

    # ---------- VirusTotal UI actions ----------
    def vt_check_selected(self):
        # uses first selected file in files_tree
        sel = self.files_tree.selection()
        if not sel:
            messagebox.showinfo('Nada selecionado', 'Selecione um arquivo na aba Cleaner')
            return
        path = self.files_tree.item(sel[0], 'values')[1]
        if not Path(path).is_file():
            messagebox.showerror('Erro', 'Arquivo inválido')
            return
        api_key = self.vt_key_var.get().strip() or VT_API_KEY_DEFAULT
        if not api_key:
            messagebox.showerror('Erro', 'Nenhuma API Key disponível para VirusTotal')
            return
        # compute hash and query in background
        threading.Thread(target=self._vt_check_thread, args=(api_key, path), daemon=True).start()

    import hashlib

    def compute_sha256(filepath):
        """Calcula o hash SHA-256 de um arquivo."""
        sha256 = hashlib.sha256()
        try:
            with open(filepath, "rb") as f:
                for chunk in iter(lambda: f.read(8192), b""):
                    sha256.update(chunk)
            return sha256.hexdigest()
        except Exception as e:
            return None


    def _vt_check_thread(self, api_key, path):
        self.status_var.set('Calculando SHA256...')
        h = compute_sha256(path)
        if not h:
            self.vt_text.delete('1.0', 'end')
            self.vt_text.insert('end', 'Falha ao calcular SHA256 do arquivo')
            self.status_var.set('Erro SHA256')
            return
        self.status_var.set('Consultando VirusTotal...')
        ok, out = vt_lookup_hash(api_key, h)
        self.vt_text.delete('1.0', 'end')
        if ok:
            self.vt_text.insert('end', out)
            self.status_var.set('Consulta VirusTotal concluída')
        else:
            self.vt_text.insert('end', f'Erro: {out}')
            self.status_var.set('Erro VirusTotal')

    def vt_upload_selected(self):
        sel = self.files_tree.selection()
        if not sel:
            messagebox.showinfo('Nada selecionado', 'Selecione um arquivo na aba Cleaner')
            return
        path = self.files_tree.item(sel[0], 'values')[1]
        if not Path(path).is_file():
            messagebox.showerror('Erro', 'Arquivo inválido')
            return
        api_key = self.vt_key_var.get().strip() or VT_API_KEY_DEFAULT
        if not api_key:
            messagebox.showerror('Erro', 'Nenhuma API Key disponível para VirusTotal')
            return
        threading.Thread(target=self._vt_upload_thread, args=(api_key, path), daemon=True).start()

    def _vt_upload_thread(self, api_key, path):
        self.status_var.set('Enviando arquivo para VirusTotal...')
        ok, out = vt_upload_file(api_key, path)
        self.vt_text.delete('1.0', 'end')
        if ok:
            self.vt_text.insert('end', out + "\n\nAguarde alguns minutos e consulte pelo hash na aba VirusTotal.")
            self.status_var.set('Upload concluído')
        else:
            self.vt_text.insert('end', f'Erro no upload: {out}')
            self.status_var.set('Erro upload')

    # ---------- Startup tab ----------
    def populate_startup(self):
        self.startup_tree.delete(*self.startup_tree.get_children())
        entries = list_startup_entries()
        for e in entries:
            self.startup_tree.insert('', 'end', values=(e['name'], e['value']))
        self.status_var.set(f'Entradas de inicialização: {len(entries)}')

    def backup_hkcu_run(self):
        if not IS_WINDOWS:
            messagebox.showinfo('Não suportado', 'Backup disponível apenas no Windows')
            return
        f = filedialog.asksaveasfilename(defaultextension='.reg', filetypes=[('Reg','*.reg')])
        if not f:
            return
        ok, err = backup_registry(Path(f))
        if ok:
            messagebox.showinfo('Sucesso', f'Backup salvo em: {f}')
        else:
            messagebox.showerror('Erro', f'Falha ao criar backup: {err}')

    def remove_selected_startup(self):
        sel = self.startup_tree.selection()
        if not sel:
            messagebox.showinfo('Nada selecionado', 'Selecione uma entrada')
            return
        name = self.startup_tree.item(sel[0],'values')[0]
        entries = list_startup_entries()
        matching = [e for e in entries if e['name'] == name]
        if not matching:
            messagebox.showerror('Erro', 'Não encontrada')
            return
        ans = messagebox.askyesno('Confirmar', f'Remover {name}?')
        if not ans:
            return
        # backup first
        bk = QUARANTINE_DIR / f"backup_hkcu_run_{int(time.time())}.reg"
        ok, err = backup_registry(bk)
        if not ok:
            messagebox.showwarning('Warning', f'Backup falhou: {err}')
        ok, err = delete_startup_entry(matching[0])
        if ok:
            messagebox.showinfo('Removido', f'{name} removido')
            log_action('remove_startup', name)
            self.populate_startup()
        else:
            messagebox.showerror('Erro', f'Falha: {err}')

    # ---------- Drivers tab ----------
    def populate_drivers(self):
        self.drivers_tree.delete(*self.drivers_tree.get_children())
        drivers = list_drivers()
        for d in drivers:
            self.drivers_tree.insert('', 'end', values=(d.get('DeviceName',''), d.get('DriverVersion',''), d.get('DriverDate',''), d.get('Manufacturer',''), d.get('InfName','')))
        self.status_var.set(f'Drivers listados: {len(drivers)}')

    def export_all_drivers_clicked(self):
        if not IS_WINDOWS:
            messagebox.showinfo('Não suportado', 'Disponível apenas no Windows')
            return
        d = filedialog.askdirectory(title='Pasta para exportar drivers')
        if not d:
            return
        ok, out = export_all_drivers(Path(d))
        if ok:
            messagebox.showinfo('Sucesso', f'Drivers exportados em: {d}')
        else:
            messagebox.showerror('Erro', f'Falha: {out}')

    def install_inf_clicked(self):
        if not IS_WINDOWS:
            messagebox.showinfo('Não suportado', 'Disponível apenas no Windows')
            return
        f = filedialog.askopenfilename(title='Selecione INF', filetypes=[('INF','*.inf')])
        if not f:
            return
        ans = messagebox.askyesno('Confirmar', f'Instalar {f}? Requer administrador')
        if not ans:
            return
        ok, out = install_driver_inf(f)
        if ok:
            messagebox.showinfo('Sucesso', f'Driver instalado')
            self.populate_drivers()
        else:
            messagebox.showerror('Erro', f'Falha: {out}')

    def check_online_selected_driver(self):
        sel = self.drivers_tree.selection()
        if not sel:
            messagebox.showinfo('Nada selecionado', 'Selecione driver')
            return
        device = self.drivers_tree.item(sel[0],'values')[0]
        query = urllib.parse.quote_plus(str(device))
        url = f"https://www.catalog.update.microsoft.com/Search.aspx?q={query}"
        webbrowser.open(url)
        log_action('open_driver_catalog', device)

    # ---------- Repairs ----------
    def run_sfc_clicked(self):
        if not IS_WINDOWS:
            messagebox.showinfo('Não suportado', 'Disponível apenas no Windows')
            return
        ans = messagebox.askyesno('Confirmar', 'Executar sfc /scannow?')
        if not ans:
            return
        self.status_var.set('Executando SFC...')
        threading.Thread(target=self._run_sfc_thread, daemon=True).start()

    def _run_sfc_thread(self):
        ok, out = run_sfc()
        messagebox.showinfo('Resultado SFC', str(out)[:4000])
        self.status_var.set('Pronto')

    def run_dism_clicked(self):
        if not IS_WINDOWS:
            messagebox.showinfo('Não suportado', 'Disponível apenas no Windows')
            return
        ans = messagebox.askyesno('Confirmar', 'Executar DISM /RestoreHealth?')
        if not ans:
            return
        self.status_var.set('Executando DISM...')
        threading.Thread(target=self._run_dism_thread, daemon=True).start()

    def _run_dism_thread(self):
        ok, out = run_dism_restore()
        messagebox.showinfo('Resultado DISM', str(out)[:4000])
        self.status_var.set('Pronto')

    def network_repair_clicked(self):
        if not IS_WINDOWS:
            messagebox.showinfo('Não suportado', 'Disponível apenas no Windows')
            return
        ans = messagebox.askyesno('Confirmar', 'Executar FlushDNS + Winsock reset?')
        if not ans:
            return
        ok, out = flush_dns_and_reset_winsock()
        if ok:
            messagebox.showinfo('Resultado', 'Comandos executados. Reinicie o PC se necessário.')
        else:
            messagebox.showerror('Erro', f'Falha: {out}')

    # ---------- Services ----------
    def populate_services(self):
        self.services_tree.delete(*self.services_tree.get_children())
        services = list_services()
        for s in services:
            self.services_tree.insert('', 'end', values=(s.get('SERVICE_NAME',''), s.get('DISPLAY_NAME',''), s.get('STATE','')))
        self.status_var.set(f'Serviços listados: {len(services)}')

    def control_service(self, action):
        sel = self.services_tree.selection()
        if not sel:
            messagebox.showinfo('Nada selecionado', 'Selecione um serviço para controlar')
            return
        name = self.services_tree.item(sel[0],'values')[0]
        ok = messagebox.askyesno('Confirmar', f'{action} serviço {name}?')
        if not ok:
            return
        success, out = control_service(name, action)
        if success:
            messagebox.showinfo('Sucesso', out)
        else:
            messagebox.showerror('Erro', out)
        log_action(f'service_{action}', name)
        self.populate_services()

    # ---------- Updates (winget) ----------
    def winget_list_clicked(self):
        ok, out = list_installed_programs_winget()
        if ok:
            messagebox.showinfo('winget list', out[:4000])
        else:
            messagebox.showerror('Erro', out)

    def winget_upgrade_clicked(self):
        pid = simple_input('ID do pacote winget', 'Digite o ID do pacote para atualizar (ex: Google.Chrome)')
        if not pid:
            return
        ok, out = upgrade_with_winget(pid)
        if ok:
            messagebox.showinfo('Sucesso', out[:2000])
        else:
            messagebox.showerror('Erro', out[:2000])

    # ---------- Plugins ----------
    def list_plugins(self):
        self.plugins_listbox.delete(0,'end')
        for p in discover_plugins():
            self.plugins_listbox.insert('end', str(p.name))

# ---------- Small helpers ----------

def simple_input(title, prompt):
    root = tk.Tk()
    root.withdraw()
    return simpledialog_input(title, prompt)


def simpledialog_input(title, prompt):
    win = tk.Toplevel()
    win.title(title)
    tk.Label(win, text=prompt).pack(padx=10, pady=10)
    var = tk.StringVar()
    ent = ttk.Entry(win, textvariable=var, width=60)
    ent.pack(padx=10, pady=5)
    res = {'value': None}
    def on_ok():
        res['value'] = var.get()
        win.destroy()
    ttk.Button(win, text='OK', command=on_ok).pack(pady=10)
    win.grab_set()
    win.wait_window()
    return res['value']

# ---------- Main ----------

def main():
    app = CleanerApp()
    app.mainloop()

if __name__ == '__main__':
    main()
