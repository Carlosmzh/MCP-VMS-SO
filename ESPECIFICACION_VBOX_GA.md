# Especificación técnica — MCP VirtualBox + SSH + Guest Additions

**Versión:** 1.0  
**Estado:** cerrada para implementación (Fase 4B fuera de alcance)  
**Ámbito:** `virtualbox-ssh-mcp`  
**Naturaleza:** especificación de contratos, configuración e invariantes. No es un paso a paso de implementación.

---

## 1. Objetivo

El MCP DEBE administrar VMs de VirtualBox y sus sistemas invitados aunque SSH no esté habilitado, usando tres canales independientes:

1. **SSH**, cuando ya funciona.
2. **VBoxManage `guestcontrol`**, cuando Guest Additions está operativo.
3. **VBoxManage de ciclo de vida**, siempre disponible en el host.

El sistema DEBE permitir:

- Listar e inspeccionar VMs.
- Encender, apagar, reiniciar y capturar pantalla.
- Detectar capacidades reales de cada VM.
- Ejecutar comandos y transferir archivos por el mejor canal disponible.
- Instalar y verificar OpenSSH Server en Windows y Linux sin depender de SSH.
- Montar la ISO de Guest Additions e instalar/actualizar Guest Additions.

---

## 2. Principios de diseño

| ID | Principio | Consecuencia normativa |
|---|---|---|
| P-01 | Canales desacoplados | Si `VBoxManage` no existe, las tools SSH DEBEN seguir funcionando. |
| P-02 | Deny-by-default | Toda tool nueva DEBE declararse L0, L1 o L2 en `core/constants.py`. |
| P-03 | Secretos efímeros | Las passwords NUNCA se guardan en `machines.json`; viven en memoria y en archivos temporales `0600` borrados en `finally`. |
| P-04 | Idempotencia | Encender una VM encendida, montar una ISO montada o instalar una clave existente NO DEBE fallar. |
| P-05 | Retorno estructurado | Las tools DEBEN devolver JSON con `ok`, datos y `next_actions`; los errores operativos NO DEBEN lanzar excepción. |
| P-06 | Sin shell del host | Los comandos DEBEN construirse como listas de argumentos; NUNCA con `shell=True`. |
| P-07 | Confinamiento | Toda ruta local DEBE pasar por `core/paths.confine_local_path`. |
| P-08 | Compatibilidad | Las tools existentes y `machines.json` actual DEBEN seguir funcionando sin cambios obligatorios. |

---

## 3. Alcance

### 3.1 Incluido

- Fase 1: capa VirtualBox, ciclo de vida, captura, estados y locks.
- Fase 2: canales SSH/`guestcontrol`, router `auto`, bootstrap SSH.
- Fase 4A: montaje de ISO de Guest Additions e instalación/actualización de GA.
- 16 tools nuevas: **156 → 172**.
- Cambios de configuración aprobados.

### 3.2 Excluido

- Fase 3: perfiles declarativos completos de laboratorio.
- Fase 4B: `vbox_create_vm`, `vbox_unattended_install`, aprovisionamiento de SO desde ISO.
- Snapshots, clonado, exportación/importación OVA.
- Red: creación de NAT networks, host-only adapters o DHCP.
- Cambios en `~/.ssh/config`.

---

## 4. Arquitectura

```
Agente / OpenCode
        │
        ▼
   MCP FastMCP
        │
        ├── core/vbox.py ──────────────► VBoxManage (host)
        │       ├── lifecycle
        │       ├── screenshot
        │       └── guest additions media
        │
        ├── core/channels/
        │       ├── ssh_channel.py ────► ssh / scp
        │       ├── guestcontrol.py ───► guestcontrol run/copyto/copyfrom
        │       └── router.py ─────────► detección + selección
        │
        ├── core/bootstrap/ ───────────► scripts Windows/Linux
        ├── core/guest_additions.py ───► instalación/upgrade GA
        ├── core/secrets.py ───────────► password_b64 + temporales
        └── core/keys.py ──────────────► claves públicas ~/.ssh/*.pub
```

### 4.1 Componentes y responsabilidades

| Componente | Responsabilidad | NO debe hacer |
|---|---|---|
| `core/vbox.py` | Descubrir y ejecutar `VBoxManage`, parsear salida, resolver VMs, estados, locks. | Gestionar SSH ni secretos de guest. |
| `core/channels/ssh_channel.py` | Construir y ejecutar `ssh`/`scp` usando `core/ssh.py`. | Parsear el estado de VirtualBox. |
| `core/channels/guestcontrol.py` | Construir `guestcontrol run/copyto/copyfrom`, gestionar `--passwordfile`. | Elegir canal por sí solo. |
| `core/channels/router.py` | Detectar capacidades y seleccionar canal. | Ejecutar comandos. |
| `core/bootstrap/` | Renderizar scripts idempotentes Windows/Linux y ejecutarlos. | Decidir el canal; lo recibe del router. |
| `core/guest_additions.py` | Comandos de montaje, instalación y upgrade de GA. | Reiniciar la VM automáticamente. |
| `core/keys.py` | Leer y validar claves públicas del host. | Leer claves privadas. |
| `core/secrets.py` | Decodificar `password_b64`, crear/borrar temporales, redactar. | Registrar secretos. |
| `tools/vbox/*` | Validar parámetros, aplicar gates y devolver JSON. | Implementar lógica de bajo nivel. |

### 4.2 Dependencias permitidas

```
tools/vbox/*  →  core/channels/*, core/bootstrap/*, core/guest_additions.py,
                 core/vbox.py, core/keys.py, core/secrets.py
core/channels/*  →  core/ssh.py, core/vbox.py, core/secrets.py
core/bootstrap/* →  core/channels/*, core/keys.py
core/guest_additions.py → core/vbox.py, core/channels/*
```

Ningún módulo de `core/` DEBE importar desde `tools/`.

---

## 5. Configuración

### 5.1 `config/machines.json`

La raíz DEBE ser un objeto con la clave `machines`. Cada entrada representa un alias lógico.

#### Esquema

| Campo | Tipo | Obligatorio | Descripción |
|---|---|---|---|
| `ssh_host` | string | Sí | Alias de `~/.ssh/config` o IP de la VM. Se valida contra self-host. |
| `os` | `"windows"` \| `"linux"` | No | Sobrescribe la inferencia desde `ostype`. |
| `ip` | string | No | IP informativa de la VM. |
| `description` | string | No | Texto libre. |
| `ssh_user` | string | No | Usuario SSH objetivo. Default: `""`; obligatorio para `vm_enable_ssh`. |
| `is_target_vm` | boolean | No | Debe ser `true` para silenciar la advertencia de self-host. |
| `vbox_vm` | string | No* | Nombre registrado en VirtualBox. |
| `vbox_uuid` | UUID | No* | UUID de VirtualBox. Tiene precedencia sobre `vbox_vm`. |
| `vbox_gc_user` | string | No | Usuario para `guestcontrol`. Default: Windows `Administrator`; Linux `ssh_user`. |
| `vbox_gc_domain` | string | No | Dominio para `guestcontrol`. Default: `""` (local). |

\* Para las tools de VirtualBox se exige al menos uno de `vbox_vm` o `vbox_uuid`. Las tools SSH no los necesitan.

#### Reglas de validación

- **C-01:** `vbox_uuid` DEBE cumplir `^[0-9a-fA-F]{8}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{12}$`.
- **C-02:** `os` DEBE ser `windows` o `linux` si está presente.
- **C-03:** `ssh_user`, `vbox_gc_user` y `vbox_gc_domain` NO DEBEN contener NUL ni saltos de línea.
- **C-04:** El JSON NO DEBE contener claves que coincidan con `(?i)password|passwd|secret|token|private_key`. Si aparecen, la carga DEBE fallar con un mensaje que indique usar `password_b64` por llamada.
- **C-05:** `ssh_host` DEBE seguir pasando por `_assert_not_self_host`.
- **C-06:** Si `vbox_uuid` y `vbox_vm` están presentes y no coinciden, `vbox_uuid` gana y se emite `warning`.
- **C-07:** Los campos nuevos son opcionales; un `machines.json` antiguo DEBE seguir cargando.

#### Ejemplo objetivo

```json
{
  "machines": {
    "win11-vm": {
      "ssh_host": "win11-vm",
      "os": "windows",
      "ip": "192.168.10.30",
      "description": "Windows 11 - Estacion de trabajo",
      "ssh_user": "usuariolocal",
      "is_target_vm": true,
      "vbox_vm": "win11lab26-2",
      "vbox_uuid": "543e29a0-f51e-4c0d-8729-bb69b6d1419f",
      "vbox_gc_user": "Administrator",
      "vbox_gc_domain": ""
    },
    "winserver-vm": {
      "ssh_host": "winserver-vm",
      "os": "windows",
      "ip": "192.168.10.10",
      "description": "Windows Server - Servidor",
      "ssh_user": "Administrador",
      "is_target_vm": true,
      "vbox_vm": "Winserv26-2",
      "vbox_uuid": "4941d79e-0925-49e7-a167-83317a24d12c",
      "vbox_gc_user": "Administrator",
      "vbox_gc_domain": ""
    },
    "mint-vm": {
      "ssh_host": "mint-vm",
      "os": "linux",
      "ip": "192.168.10.40",
      "description": "Linux Mint - Lab carlos+sudo",
      "ssh_user": "carlos",
      "is_target_vm": true,
      "vbox_vm": "linuxmintxfce",
      "vbox_uuid": "be5885ce-e781-4865-9298-a2bbab5c7819",
      "vbox_gc_user": "carlos",
      "vbox_gc_domain": ""
    },
    "ubuntu-vm": {
      "ssh_host": "ubuntu-vm",
      "os": "linux",
      "ip": "192.168.10.20",
      "description": "Ubuntu Server",
      "ssh_user": "carlos",
      "is_target_vm": true,
      "vbox_vm": "ubuntu-server",
      "vbox_uuid": "c14b7f69-61ea-4c53-b767-f3627bf2dba0",
      "vbox_gc_user": "carlos",
      "vbox_gc_domain": ""
    }
  }
}
```

### 5.2 `config/machines.example.json`

DEBE documentar los mismos campos con valores ficticios y comentarios en `description`. NO DEBE contener UUIDs reales ni IPs reales.

### 5.3 `opencode.json`

```json
{
  "$schema": "https://opencode.ai/config.json",
  "mcp": {
    "virtualbox_ssh": {
      "type": "local",
      "command": [".venv\\Scripts\\python.exe", "server.py"],
      "cwd": ".",
      "enabled": true,
      "timeout": 600000
    }
  }
}
```

**Justificación:** instalación de OpenSSH, dependencias de GA y `guestcontrol` pueden superar 120 s.

### 5.4 `.gitignore`

Añadir:

```gitignore
logs/evidence/
```

**Motivo:** capturas, evidencias y scripts temporales no deben versionarse.

### 5.5 README

DEBE actualizarse:

- Catálogo de **172 tools**.
- Sección “Control de VirtualBox”.
- Sección “Bootstrap SSH sin SSH”.
- Requisitos: Guest Additions, UAC, sudo, host key.
- Limitación: sin SSH ni GA no hay automatización total.

---

## 6. Capa VirtualBox

### 6.1 Descubrimiento de `VBoxManage`

Orden normativo:

1. Variable de entorno `VBOXMANAGE_PATH`, si es una ruta absoluta existente.
2. `shutil.which("VBoxManage")` o `shutil.which("VBoxManage.exe")`.
3. Rutas por plataforma:
   - Windows: `%ProgramFiles%\Oracle\VirtualBox\VBoxManage.exe`, `%ProgramFiles(x86)%\Oracle\VirtualBox\VBoxManage.exe`.
   - Linux: `/usr/bin/VBoxManage`, `/usr/local/bin/VBoxManage`.
   - macOS: `/Applications/VirtualBox.app/Contents/MacOS/VBoxManage`.
4. Si no se encuentra: error `VBOX_NOT_FOUND` con enlace de descarga e instrucción de instalar VirtualBox.

**VB-01:** El resultado PUEDE cachearse en proceso; DEBE invalidarse si la ruta deja de existir.

### 6.2 Ejecución

- Lista de argumentos, sin shell.
- `subprocess.run(..., capture_output=True, timeout=..., text=True, encoding="utf-8", errors="replace")`.
- En Windows, `creationflags=CREATE_NO_WINDOW`.
- Salida truncada a `MAX_OUTPUT_CHARS`; conservar inicio y final.
- Código de retorno distinto de 0 → error operativo, salvo que el comando sea de lectura y la salida sea parseable.
- Líneas `VBoxManage.exe: error:` DEBEN extraerse a `details.vbox_error`.
- Timeout → matar proceso y devolver `TIMEOUT`.

### 6.3 Locks

- Lock por VM para `start`, `stop`, `restart`, `storageattach` y `upgradega`.
- Clave del lock: UUID si existe, si no nombre.
- Adquisición con timeout de 30 s; si falla → `VM_BUSY`.

### 6.4 Contexto de usuario

**VB-02:** `VBoxManage` DEBE ejecutarse con el mismo usuario que registró las VMs. Si falla con `E_ACCESSDENIED` o “machine not registered”, el error DEBE sugerir:

- Ejecutar el MCP con el usuario dueño de las VMs, o
- Definir `VBOX_USER_HOME` apuntando al perfil correcto.

---

## 7. Resolución de VM y modelo de estado

### 7.1 Resolución

Dado `machine` (alias):

1. Cargar `machines.json`.
2. Si no existe → `VM_NOT_FOUND` con lista de alias.
3. Leer `vbox_uuid`; si existe, usarlo como referencia.
4. Si no, leer `vbox_vm`; usarlo como referencia.
5. Si ninguno existe → `VM_NOT_MAPPED` con instrucción de añadir `vbox_vm` o `vbox_uuid`.
6. Verificar con `showvminfo` que la referencia existe.
7. Si `vbox_uuid` y `vbox_vm` apuntan a VMs distintas → `VM_AMBIGUOUS`; no continuar.

### 7.2 Estados normalizados

| `VMState` de VBox | Estado interno | `is_running` |
|---|---|---|
| `poweroff` | `poweroff` | false |
| `running` | `running` | true |
| `paused` | `paused` | false |
| `saved` | `saved` | false |
| `aborted` | `aborted` | false |
| `starting` | `starting` | false |
| `stopping` | `stopping` | false |
| `restoring` | `restoring` | false |
| `snapshotting` | `snapshotting` | false |
| `deleting` | `deleting` | false |
| otro | `unknown` | false |

**ST-01:** La clave de estado es `VMState`; se PUEDE aceptar `state` como fallback.  
**ST-02:** El estado crudo DEBE conservarse en `state_raw`.

### 7.3 Guest Additions

`GuestAdditionsRunLevel`:

| Valor | Significado | `guestcontrol_ready` |
|---|---|---|
| 0 / ausente | No instalado o no operativo | false |
| 1 | Servicio de sistema | true |
| 2 | Sesión | true |
| 3 | Seamless | true |

**GA-01:** `guestcontrol_ready = state == "running" and runlevel >= 1`.  
**GA-02:** `GuestAdditionsVersion` PUEDE ser `null`; no DEBE inferirse.  
**GA-03:** Con la VM apagada, las claves de GA suelen estar ausentes; el parser DEBE devolver `null`, no error.

### 7.4 Inferencia de OS

| `ostype` | OS inferido |
|---|---|
| Empieza por `Windows` | `windows` |
| Contiene `Ubuntu`, `Linux`, `Debian`, `Mint`, `Fedora`, `Red Hat`, `CentOS`, `Oracle`, `SUSE` | `linux` |
| Otro | `unknown` |

**OS-01:** `machines.json.os` tiene precedencia.  
**OS-02:** Si el OS es `unknown` y la tool lo necesita → `OS_UNKNOWN` con instrucción de añadir `"os"`.

---

## 8. Canales

### 8.1 Detección de capacidades

`detect_capabilities(machine)` DEBE:

1. Resolver la VM y leer estado, `ostype`, GA.
2. Si la VM no está `running`:
   - `ssh_ready = false`
   - `guestcontrol_ready = false`
   - `recommended_channel = "none"`
3. Si está `running`:
   - Probar SSH con `BatchMode=yes`, `ConnectTimeout=10`, comando `echo MCP_PROBE_OK`.
   - `ssh_ready = rc == 0 and "MCP_PROBE_OK" in stdout`.
   - `guestcontrol_ready = GA runlevel >= 1`.
4. `recommended_channel`:
   - `ssh` si `ssh_ready`.
   - `guestcontrol` si `guestcontrol_ready`.
   - `none` en otro caso.

**CH-01:** La prueba SSH NO DEBE modificar `known_hosts`.  
**CH-02:** Si el host key no se conoce, DEBE devolver `SSH_HOST_KEY_UNKNOWN` con instrucción de aceptarlo manualmente.  
**CH-03:** El timeout total de `vm_probe` NO DEBE superar 20 s.

### 8.2 Canal SSH

- Reutiliza `core/ssh.py`: `build_ssh_args`, `build_scp_args`, `run_process`.
- Windows:
  - `powershell.exe -NoProfile -NonInteractive -ExecutionPolicy Bypass -EncodedCommand <base64 UTF-16LE>`.
- Linux:
  - `bash -lc <comando>` o `sh -c <comando>`.
- Upload: `scp` host → guest.
- Download: `scp` guest → host.

**SSH-01:** El alias DEBE existir en `~/.ssh/config`; si no, `SSH_ALIAS_NOT_FOUND`.  
**SSH-02:** El usuario SSH DEBE ser el configurado en el alias o en `ssh_user`; la tool NO DEBE editar `~/.ssh/config`.  
**SSH-03:** `return_code == 255` indica error de conexión/autenticación, no del comando remoto.

### 8.3 Canal `guestcontrol`

#### Ejecución

```text
VBoxManage guestcontrol <vm-ref> run
  --exe=<ruta-whitelisted>
  --username=<usuario>
  --passwordfile=<archivo-temporal>
  --domain=<dominio>
  --timeout=<ms>
  --wait-stdout
  --wait-stderr
  -- <args...>
```

**GC-01:** `--exe` DEBE pertenecer a una whitelist:

- Windows: `C:\Windows\System32\WindowsPowerShell\v1.0\powershell.exe`, `C:\Windows\System32\cmd.exe`.
- Linux: `/bin/bash`, `/bin/sh`.

**GC-02:** Los argumentos del comando DEBEN ir después de `--`.  
**GC-03:** `--passwordfile` DEBE apuntar a un archivo temporal `0600`, borrado en `finally`.  
**GC-04:** La password NUNCA DEBE aparecer en argv, logs ni JSON.  
**GC-05:** Si faltan `username` o `password_b64` → `CREDENTIALS_REQUIRED`; no se intenta el comando.  
**GC-06:** Si la VM no está `running` o GA no está listo → `GA_UNAVAILABLE`.

#### Copia

```text
VBoxManage guestcontrol <vm-ref> copyto
  --username=<usuario> --passwordfile=<archivo> --domain=<dominio>
  <host-source> <guest-destination>
```

```text
VBoxManage guestcontrol <vm-ref> copyfrom
  --username=<usuario> --passwordfile=<archivo> --domain=<dominio>
  --no-replace
  <guest-source> <host-destination>
```

**GC-07:** `copyto`/`copyfrom` NO DEBEN usar `--` antes de las rutas.  
**GC-08:** `copyfrom` DEBE usar `--no-replace`.  
**GC-09:** `copyto` PUEDE sobrescribir en el guest, igual que `scp`.

### 8.4 Router `auto`

Orden:

1. Si `ssh_ready` → SSH.
2. Si no, y `guestcontrol_ready` y hay credenciales → `guestcontrol`.
3. Si no → `NO_CHANNEL` con `next_actions`.

**RT-01:** El fallback SSH → `guestcontrol` SOLO DEBE ocurrir si el error SSH es de conexión/autenticación (`return_code == 255` o patrones equivalentes).  
**RT-02:** Si el comando remoto falla con código distinto de 0, NO DEBE reintentarse por `guestcontrol`.  
**RT-03:** Si el fallback se omite, el retorno DEBE incluir `fallback_skipped_reason`.

---

## 9. Seguridad y política

### 9.1 Clasificación

| Nivel | Tools | Gate |
|---|---|---|
| **L0** | `vbox_list_vms`, `vbox_get_vm_info`, `vbox_status`, `vbox_capabilities`, `vm_probe`, `vm_bootstrap_status` | Sin `confirm`. |
| **L1** | `vbox_start`, `vbox_screenshot`, `vm_exec`, `vm_upload`, `vm_download`, `vm_enable_ssh`, `vbox_guest_additions_media`, `vm_install_guest_additions` | `confirm=true`. |
| **L2** | `vbox_stop`, `vbox_restart` | `confirm=true` + `acknowledge=true` + `ack_text=ACK_SSH` + eco exacto de `machine`. |

**SEC-01:** Toda tool registrada DEBE estar en exactamente una lista (salvo la excepción documentada de red).  
**SEC-02:** `READONLY_TOOLS` DEBE ser disjunta de L1/L2.  
**SEC-03:** Las tools L2 NO DEBEN ejecutar `VBoxManage` si falta cualquier freno; DEBEN devolver `dry_run`.  
**SEC-04:** Las tools L1 DEBEN llamar a `require_confirmation` además del wrapper de `apply_policy` (doble barrera).

### 9.2 Contrato L2

```python
require_double_confirm(
    confirm=True,
    acknowledge=True,
    ack_text=ACK_SSH,
    expected_ack=ACK_SSH,
    echo=machine,
    expected_echo=machine,
    tool_name="vbox_stop",
)
```

Si falta algo:

```json
{
  "ok": false,
  "dry_run": true,
  "warning": "'vbox_stop' es IRREVERSIBLE o puede cortar SSH. ...",
  "would_run": "vbox_stop (objetivo='ubuntu-vm')",
  "missing": ["acknowledge=true"]
}
```

**SEC-05:** `would_run` NO DEBE contener secretos.

### 9.3 Secretos

- `password_b64`: base64 UTF-8, validado por `core.validators.validate_password_b64`.
- Decodificación solo en memoria.
- Archivo temporal:
  - Ruta bajo `%TEMP%`/`/tmp`.
  - `0600` (POSIX) o ACL solo para el usuario actual (Windows).
  - Borrado en `finally`.
- `core.audit.sanitize_text` DEBE aplicarse a mensajes y salidas antes de devolverlas.
- Prohibido registrar: password, `password_b64`, claves privadas, tokens.

**SEC-06:** La password NUNCA DEBE interpolarse en un script.  
**SEC-07:** El archivo de password del guest DEBE borrarse con `trap` o en el `finally` del runner.

### 9.4 Confinamiento de rutas

| Operación | Raíz | `for_write` | Regla |
|---|---|---|---|
| `vm_upload.local_path` | `DEFAULT_UPLOAD_ROOT` (raíz del proyecto) | false | Rechaza `.ssh`, `.env`, credenciales. |
| `vm_download.local_path` | `DEFAULT_DOWNLOAD_ROOT` (`logs/evidence`) | true | No sobrescribe. |
| `vbox_screenshot` | `DEFAULT_DOWNLOAD_ROOT` | true | No sobrescribe. |

**SEC-08:** `vm_download` DEBE rechazar rutas existentes, sin excepción.  
**SEC-09:** `vbox_screenshot` DEBE validar el nombre con `^[A-Za-z0-9._-]{1,80}\.png$`.

### 9.5 Claves públicas

`core/keys.py`:

- Busca en `~/.ssh/`: `id_ed25519.pub`, `id_rsa.pub`, `id_ecdsa.pub`, `sk-ssh-ed25519@openssh.com.pub`.
- Solo archivos `.pub`.
- Rechaza contenido que contenga `PRIVATE KEY`.
- Valida que empiece por `ssh-`, `ecdsa-` o `sk-`.
- Devuelve `public_key`, `path`, `fingerprint` (`SHA256:...`).
- NO registra la clave completa.

**SEC-10:** La excepción a la denylist `.ssh` es SOLO para lectura de `.pub`; NUNCA para claves privadas.

### 9.6 Auditoría

Cada tool mutante DEBE registrar un JSONL con:

```json
{
  "ts": "2026-11-18T12:00:00Z",
  "tool": "vm_exec",
  "level": "L1",
  "machine": "ubuntu-vm",
  "channel": "ssh",
  "os": "linux",
  "user": "carlos",
  "domain": "",
  "cmd_sha256": "…",
  "cmd_len": 42,
  "rc": 0,
  "duration_ms": 123,
  "timeout_s": 60,
  "result": "ok"
}
```

**AUD-01:** No se registra el texto del comando.  
**AUD-02:** No se registra `stdout`/`stderr`.  
**AUD-03:** `password_b64` y passwords se redactan antes de cualquier log.

---

## 10. Especificación de tools

Convenciones comunes:

- `machine` es siempre un alias de `machines.json`.
- Los errores operativos devuelven `{"ok": false, "error": "...", ...}`.
- Los errores de validación lanzan `ValueError`.
- Los timeouts se expresan en segundos en la firma y en milisegundos en `guestcontrol`.
- `confirm` es obligatorio en L1; el wrapper de política lo exige.

---

### 10.1 `vbox_list_vms` — L0

**Firma**

```python
def vbox_list_vms(include_details: bool = True) -> dict
```

**Parámetros**

| Nombre | Tipo | Default | Validación |
|---|---|---|---|
| `include_details` | bool | `True` | Si es `False`, solo `list vms`. |

**Contrato**

1. Resolver `VBoxManage`.
2. Ejecutar `list vms`; parsear líneas `"Name" {uuid}`.
3. Si `include_details`, ejecutar `showvminfo <uuid> --machinereadable` por VM.
4. Mapear alias de `machines.json` por `vbox_uuid` o `vbox_vm`.
5. Si una VM falla, incluirla con `state="unknown"` y `warning`; no abortar.
6. Si `machines.json` falla, listar igual con `warning`.

**Retorno**

```json
{
  "ok": true,
  "vboxmanage": {"path": "C:\\...\\VBoxManage.exe", "version": "7.2.2r170484"},
  "count": 4,
  "vms": [
    {
      "name": "win11lab26-2",
      "uuid": "543e29a0-f51e-4c0d-8729-bb69b6d1419f",
      "state": "poweroff",
      "ostype": "Windows 11 (64-bit)",
      "os": "windows",
      "memory_mb": 8196,
      "cpus": 4,
      "ga": {"runlevel": null, "version": null},
      "mapped_machines": ["win11-vm"]
    }
  ],
  "warnings": []
}
```

**Errores:** `VBOX_NOT_FOUND`, `VBOX_ERROR`, `TIMEOUT`.

**Idempotencia:** lectura pura.

---

### 10.2 `vbox_get_vm_info` — L0

**Firma**

```python
def vbox_get_vm_info(machine: str) -> dict
```

**Contrato**

1. Resolver la VM.
2. Ejecutar `showvminfo --machinereadable`.
3. Parsear `clave=valor`, strip de comillas.
4. Extraer:
   - `name`, `UUID`, `ostype`, `VMState`, `memory`, `cpus`, `firmware`, `graphicscontroller`, `vram`.
   - `GuestAdditionsRunLevel`, `GuestAdditionsVersion`.
   - NICs 1–8: `nicN`, `hostonlyadapterN`, `macaddressN`, `cableconnectedN`.
   - Storage: `storagecontrollernameN`, `storagecontrollertypeN`, y claves `"<CTL>-<port>-<device>"` con valor distinto de `none`/`emptydrive`.
   - Shares: `SharedFolderNameMachineMappingN`, `SharedFolderPathMachineMappingN`.
5. NO incluir por defecto `CfgFile`, `LogFldr`, `SnapFldr`, `NvramFile`.

**Retorno**

```json
{
  "ok": true,
  "machine": "win11-vm",
  "vm": {
    "name": "win11lab26-2",
    "uuid": "543e29a0-f51e-4c0d-8729-bb69b6d1419f",
    "state": "poweroff",
    "state_raw": "poweroff",
    "ostype": "Windows 11 (64-bit)",
    "os": "windows",
    "memory_mb": 8196,
    "cpus": 4,
    "firmware": "efi",
    "graphics_controller": "vboxsvga",
    "vram_mb": 128,
    "ga": {"runlevel": null, "version": null},
    "nics": [
      {
        "index": 1,
        "type": "hostonly",
        "hostonly_adapter": "VirtualBox Host-Only Ethernet Adapter",
        "mac": "080027...",
        "cable_connected": true
      }
    ],
    "storage": [
      {
        "controller": "SATA",
        "controller_type": "IntelAhci",
        "port": 0,
        "device": 0,
        "medium": "C:\\Users\\ASUS\\VirtualBox VMs\\win11lab26-2\\win11lab26-2.vdi",
        "kind": "hdd"
      }
    ],
    "shared_folders": []
  },
  "warnings": []
}
```

**Errores:** `VM_NOT_FOUND`, `VM_NOT_MAPPED`, `VBOX_ERROR`, `TIMEOUT`.

---

### 10.3 `vbox_status` — L0

**Firma**

```python
def vbox_status(machine: str) -> dict
```

**Contrato**

1. Resolver la VM.
2. Leer solo `VMState`, `ostype`, GA, `memory`, `cpus`.
3. No probar SSH.
4. Calcular `next_actions`:
   - `poweroff` → `["vbox_start"]`.
   - `running` sin GA → `["vm_probe"]`.
   - `paused` → `["vbox_stop(force=true)"]`.

**Retorno**

```json
{
  "ok": true,
  "machine": "ubuntu-vm",
  "vm": "ubuntu-server",
  "uuid": "c14b7f69-61ea-4c53-b767-f3627bf2dba0",
  "state": "poweroff",
  "running": false,
  "ostype": "Ubuntu (64-bit)",
  "os": "linux",
  "ga": {"runlevel": null, "version": null},
  "next_actions": ["vbox_start"]
}
```

---

### 10.4 `vbox_capabilities` — L0

**Firma**

```python
def vbox_capabilities() -> dict
```

**Contrato**

1. Resolver `VBoxManage`.
2. Ejecutar `--version`, `list systemproperties`, `list hostonlyifs`, `list natnets`.
3. Localizar ISO de GA:
   - `Default Guest Additions ISO` de `list systemproperties`.
   - Fallback: `Path(VBoxManage).parent / "VBoxGuestAdditions.iso"`.
4. Devolver `supported=false` si `VBoxManage` no existe, sin lanzar.

**Retorno**

```json
{
  "ok": true,
  "supported": true,
  "host_os": "Windows",
  "vboxmanage": {"path": "C:\\...\\VBoxManage.exe", "version": "7.2.2r170484"},
  "default_machine_folder": "C:\\Users\\ASUS\\VirtualBox VMs",
  "ga_iso": {
    "path": "C:\\Program Files\\Oracle\\VirtualBox\\VBoxGuestAdditions.iso",
    "exists": true,
    "size_bytes": 53135360
  },
  "hostonly_adapters": [
    {
      "name": "VirtualBox Host-Only Ethernet Adapter",
      "ip": "192.168.10.1",
      "netmask": "255.255.255.0",
      "status": "Up",
      "guid": "b615c242-8522-455c-9b65-6015b1a2a7e5"
    }
  ],
  "natnets": [],
  "warnings": []
}
```

---

### 10.5 `vbox_start` — L1

**Firma**

```python
def vbox_start(
    machine: str,
    headless: bool = True,
    timeout_seconds: int = 120,
    confirm: bool = False,
) -> dict
```

**Contrato**

1. `require_confirmation(confirm, "vbox_start")`.
2. Resolver VM.
3. Si `running` → `already_running=true`, `ok=true`, sin comando.
4. Si `paused` → `VM_PAUSED` con `next_actions=["vbox_stop(force=true)"]`.
5. Si `starting` → esperar hasta `running` o timeout.
6. Ejecutar `startvm <ref> --type headless|gui`.
7. Poll cada 2 s hasta `running` o `timeout_seconds`.
8. Si timeout → `START_TIMEOUT`, incluir estado final.

**Retorno**

```json
{
  "ok": true,
  "machine": "ubuntu-vm",
  "started": true,
  "already_running": false,
  "state": "running",
  "waited_seconds": 12,
  "command": "startvm c14b7f69-... --type headless"
}
```

**Errores:** `VM_NOT_FOUND`, `VM_PAUSED`, `START_TIMEOUT`, `VBOX_ERROR`, `VM_BUSY`.

**Idempotencia:** `running` → no-op exitoso.  
**Timeout:** 30–600 s; default 120.

---

### 10.6 `vbox_screenshot` — L1

**Firma**

```python
def vbox_screenshot(
    machine: str,
    output_name: str = "",
    confirm: bool = False,
) -> dict
```

**Contrato**

1. `require_confirmation`.
2. Resolver VM; exigir `running`; si no → `VM_NOT_RUNNING`.
3. Validar `output_name` con `^[A-Za-z0-9._-]{1,80}\.png$`.
4. Default: `f"{machine}-{UTC:%Y%m%dT%H%M%SZ}.png"`.
5. Construir ruta bajo `DEFAULT_DOWNLOAD_ROOT`; `confine_local_path(..., for_write=True)`.
6. Ejecutar `controlvm <ref> screenshotpng <path>`.
7. Verificar firma PNG (`\x89PNG\r\n\x1a\n`) y dimensiones.
8. Devolver ruta absoluta, relativa, tamaño, ancho y alto.

**Retorno**

```json
{
  "ok": true,
  "machine": "ubuntu-vm",
  "path": "C:\\...\\logs\\evidence\\ubuntu-vm-20261118T120000Z.png",
  "relative_path": "logs/evidence/ubuntu-vm-20261118T120000Z.png",
  "size_bytes": 123456,
  "width": 1024,
  "height": 768
}
```

**Errores:** `VM_NOT_RUNNING`, `PATH_REJECTED`, `SCREENSHOT_FAILED`, `SCREENSHOT_INVALID`.

**Idempotencia:** no sobrescribe; cada llamada DEBE usar un nombre único.

---

### 10.7 `vbox_stop` — L2 `ACK_SSH`

**Firma**

```python
def vbox_stop(
    machine: str,
    force: bool = False,
    timeout_seconds: int = 120,
    confirm: bool = False,
    acknowledge: bool = False,
    ack_text: str = "",
    echo_confirm: str = "",
) -> dict
```

**Contrato**

1. `require_double_confirm` con `expected_ack=ACK_SSH`, `expected_echo=machine`.
2. Si falta algo → `dry_run` y NO ejecutar `VBoxManage`.
3. Resolver VM.
4. Si `poweroff`/`saved` → `already_stopped=true`, `ok=true`.
5. Si `paused`:
   - `force=false` → `VM_PAUSED` con hint `force=true`.
   - `force=true` → `controlvm poweroff`.
6. Si `running`:
   - `force=false` → `controlvm acpipowerbutton`; poll hasta `poweroff`.
   - `force=true` → `controlvm poweroff`; poll.
7. Si timeout → `STOP_TIMEOUT`; estado final.

**Retorno**

```json
{
  "ok": true,
  "machine": "ubuntu-vm",
  "stopped": true,
  "already_stopped": false,
  "method": "acpi",
  "state": "poweroff",
  "waited_seconds": 18,
  "command": "controlvm c14b7f69-... acpipowerbutton"
}
```

**Errores:** `STOP_TIMEOUT`, `VM_PAUSED`, `VBOX_ERROR`, `VM_BUSY`.

---

### 10.8 `vbox_restart` — L2 `ACK_SSH`

**Firma**

```python
def vbox_restart(
    machine: str,
    force_stop: bool = False,
    headless: bool = True,
    stop_timeout_seconds: int = 120,
    start_timeout_seconds: int = 120,
    confirm: bool = False,
    acknowledge: bool = False,
    ack_text: str = "",
    echo_confirm: str = "",
) -> dict
```

**Contrato**

1. L2 con `ACK_SSH` y eco de `machine`.
2. Lock de VM.
3. Si `poweroff`/`saved` → solo start; `restart_mode="start_only"`, `warning`.
4. Si `running`/`paused` → stop + start.
5. Si el stop falla → NO iniciar; `RESTART_ABORTED`.
6. Si el start falla → `RESTART_PARTIAL` con estado final.

**Retorno**

```json
{
  "ok": true,
  "machine": "ubuntu-vm",
  "restarted": true,
  "restart_mode": "stop_start",
  "stop": {"ok": true, "method": "acpi"},
  "start": {"ok": true, "state": "running"},
  "state": "running"
}
```

---

### 10.9 `vm_probe` — L0

**Firma**

```python
def vm_probe(machine: str) -> dict
```

**Contrato**

1. Resolver VM.
2. Leer estado, `ostype`, GA.
3. Si no está `running`: no probar SSH.
4. Si está `running`: probar SSH con timeout 10 s.
5. Calcular `guestcontrol_ready`, `recommended_channel`, `reasons`, `next_actions`.

**Retorno**

```json
{
  "ok": true,
  "machine": "ubuntu-vm",
  "vbox": {
    "name": "ubuntu-server",
    "uuid": "c14b7f69-61ea-4c53-b767-f3627bf2dba0",
    "state": "running",
    "ostype": "Ubuntu (64-bit)",
    "ga_runlevel": 1,
    "ga_version": "7.2.2"
  },
  "os": "linux",
  "ssh_ready": true,
  "guestcontrol_ready": true,
  "recommended_channel": "ssh",
  "reasons": ["SSH responde a echo MCP_PROBE_OK"],
  "next_actions": []
}
```

**Errores:** `VM_NOT_FOUND`, `VM_NOT_MAPPED`, `VBOX_ERROR`.

**Timeout:** total ≤ 20 s.

---

### 10.10 `vm_exec` — L1

**Firma**

```python
def vm_exec(
    machine: str,
    command: str,
    channel: str = "auto",
    shell: str = "auto",
    username: str = "",
    password_b64: str = "",
    domain: str = "",
    timeout_seconds: int = 60,
    confirm: bool = False,
) -> dict
```

**Parámetros**

| Nombre | Validación |
|---|---|
| `command` | No vacío; ≤ 100 000 caracteres; sin NUL. |
| `channel` | `auto`, `ssh`, `guestcontrol`. |
| `shell` | `auto`, `powershell`, `cmd`, `bash`, `sh`. |
| `username` | Requerido si el canal es `guestcontrol`. |
| `password_b64` | Requerido si el canal es `guestcontrol`. |
| `timeout_seconds` | 1–600. |

**Contrato**

1. `require_confirmation`.
2. Resolver OS y capacidades.
3. Validar compatibilidad shell/OS:
   - Windows: `powershell`, `cmd`; `auto` → `powershell`.
   - Linux: `bash`, `sh`; `auto` → `bash`.
   - Incompatible → `UNSUPPORTED_SHELL`.
4. Si `channel=ssh`: ejecutar por SSH.
5. Si `channel=guestcontrol`: exigir credenciales y GA; ejecutar por `guestcontrol`.
6. Si `auto`:
   - SSH primero.
   - Fallback a GC solo si SSH devuelve 255 y hay credenciales.
   - Si no hay credenciales, devolver el error SSH con `fallback_skipped_reason`.
7. Redactar secretos en `command`, `stdout`, `stderr`.
8. Auditoría con `cmd_sha256` y longitud.

**Retorno**

```json
{
  "ok": true,
  "machine": "ubuntu-vm",
  "channel": "ssh",
  "shell": "bash",
  "command_sha256": "…",
  "return_code": 0,
  "stdout": "…",
  "stderr": "",
  "duration_ms": 123,
  "truncated": false
}
```

**Errores:** `CREDENTIALS_REQUIRED`, `GA_UNAVAILABLE`, `SSH_NOT_READY`, `COMMAND_FAILED`, `TIMEOUT`, `UNSUPPORTED_SHELL`.

**RT-01/RT-02:** el fallback NO DEBE ocurrir por un comando remoto fallido.

---

### 10.11 `vm_upload` — L1

**Firma**

```python
def vm_upload(
    machine: str,
    local_path: str,
    remote_path: str,
    channel: str = "auto",
    username: str = "",
    password_b64: str = "",
    domain: str = "",
    timeout_seconds: int = 120,
    confirm: bool = False,
) -> dict
```

**Contrato**

1. `require_confirmation`.
2. `local_path` → `confine_local_path(root=DEFAULT_UPLOAD_ROOT, for_write=False)`.
3. `remote_path`: no vacío, ≤ 1024, sin NUL.
4. SSH: `scp` con `build_scp_args`.
5. GC: `copyto` con `--username`, `--passwordfile`, `--domain`.
6. `auto`: SSH primero; fallback solo en 255.
7. Devolver bytes enviados, canal y rutas.

**Retorno**

```json
{
  "ok": true,
  "machine": "ubuntu-vm",
  "channel": "ssh",
  "local_path": "C:\\...\\scripts\\bootstrap.sh",
  "remote_path": "/tmp/bootstrap.sh",
  "bytes_sent": 1234,
  "duration_ms": 500
}
```

**Errores:** `PATH_REJECTED`, `CREDENTIALS_REQUIRED`, `GA_UNAVAILABLE`, `SCP_FAILED`, `TIMEOUT`.

---

### 10.12 `vm_download` — L1

**Firma**

```python
def vm_download(
    machine: str,
    remote_path: str,
    local_path: str,
    channel: str = "auto",
    username: str = "",
    password_b64: str = "",
    domain: str = "",
    timeout_seconds: int = 120,
    confirm: bool = False,
) -> dict
```

**Contrato**

1. `require_confirmation`.
2. `local_path` → `confine_local_path(root=DEFAULT_DOWNLOAD_ROOT, for_write=True)`; no sobrescribe.
3. SSH: `scp` guest → host.
4. GC: `copyfrom` con `--no-replace`.
5. `auto`: SSH primero; fallback solo en 255.

**Retorno**

```json
{
  "ok": true,
  "machine": "ubuntu-vm",
  "channel": "ssh",
  "remote_path": "/var/log/syslog",
  "local_path": "C:\\...\\logs\\evidence\\syslog.txt",
  "bytes_received": 4096,
  "duration_ms": 300
}
```

**Errores:** `PATH_REJECTED` (incluye “ya existe”), `SCP_FAILED`, `CREDENTIALS_REQUIRED`, `TIMEOUT`.

---

### 10.13 `vm_enable_ssh` — L1

**Firma**

```python
def vm_enable_ssh(
    machine: str,
    ssh_user: str = "",
    public_key: str = "",
    password_b64: str = "",
    gc_username: str = "",
    gc_domain: str = "",
    confirm: bool = False,
    dry_run: bool = False,
    force: bool = False,
    timeout_seconds: int = 600,
) -> dict
```

**Parámetros**

| Nombre | Default | Regla |
|---|---|---|
| `ssh_user` | `machines.json.ssh_user` | Obligatorio; no vacío. |
| `public_key` | `""` | Si vacío, leer `~/.ssh/*.pub`; si no hay, `PUBLIC_KEY_NOT_FOUND`. |
| `password_b64` | `""` | Obligatorio para `guestcontrol`. |
| `gc_username` | Windows `Administrator`; Linux `ssh_user` | Usuario de `guestcontrol`. |
| `gc_domain` | `machines.json.vbox_gc_domain` o `""` | Dominio local/AD. |
| `dry_run` | `false` | Renderiza y devuelve el plan; no ejecuta. |
| `force` | `false` | Si SSH ya funciona, reaplica el bootstrap. |
| `timeout_seconds` | `600` | 60–1800. |

**Precondiciones**

1. VM `running`; si no → `VM_NOT_RUNNING` + `next_actions=["vbox_start"]`.
2. GA runlevel ≥ 1; si no → `GA_UNAVAILABLE` + pasos manuales.
3. OS conocido; si no → `OS_UNKNOWN`.
4. Si SSH ya responde y `force=false` → `already_enabled=true`, sin cambios.

**Contrato**

1. Validar y normalizar la clave pública.
2. Renderizar script idempotente según OS.
3. Si `dry_run`: devolver `would_run` con pasos y comandos resumidos; NO tocar la VM.
4. Subir el script por `guestcontrol copyto` a un temporal del guest.
5. Ejecutar por `guestcontrol run`.
6. Parsear marcadores `MCP_STEP` y `MCP_RESULT`.
7. Limpiar el script temporal del guest y el archivo de password del host.
8. Verificar SSH con reintentos (3 s, hasta 60 s).
9. Devolver `steps`, `changed`, `ssh_ready`, `reboot_required`, `next_actions`.

**Windows**

- Si `gc_username` no es elevado → `ELEVATION_REQUIRED`.
- Instalar `OpenSSH.Server~~~~0.0.1.0` si falta.
- `sshd` automático y arrancado.
- Regla de firewall `OpenSSH-Server-In-TCP`.
- Clave:
  - `ssh_user` en Administrators → `%ProgramData%\ssh\administrators_authorized_keys`.
  - Else → `%USERPROFILE%\.ssh\authorized_keys`.
- ACL con `*S-1-5-32-544` y `*S-1-5-18`.
- `DefaultShell` → PowerShell.
- `PasswordAuthentication no` opcional.
- Reiniciar `sshd`.

**Linux**

- Detectar `apt-get`, `dnf` o `yum`; instalar `openssh-server`.
- Si `gc_username != root`: `sudo -S` con archivo temporal; si falla → `SUDO_UNAVAILABLE`.
- Drop-in `/etc/ssh/sshd_config.d/50-mcp-lab.conf`:
  ```
  Port 22
  PubkeyAuthentication yes
  PasswordAuthentication no
  ```
- Asegurar `Include /etc/ssh/sshd_config.d/*.conf` (backup si se modifica).
- `authorized_keys` del `ssh_user` con `700/600` y owner correcto.
- Firewall solo si ya está activo.
- `sshd -t`; reiniciar; verificar puerto.

**Retorno**

```json
{
  "ok": true,
  "machine": "ubuntu-vm",
  "os": "linux",
  "channel": "guestcontrol",
  "ssh_user": "carlos",
  "gc_username": "carlos",
  "public_key_fingerprint": "SHA256:…",
  "steps": [
    {"id": "install_openssh", "status": "ok"},
    {"id": "install_public_key", "status": "ok"},
    {"id": "restart_sshd", "status": "ok"}
  ],
  "changed": true,
  "ssh_ready": true,
  "reboot_required": false,
  "warnings": [],
  "next_actions": []
}
```

**Errores:** `VM_NOT_RUNNING`, `GA_UNAVAILABLE`, `OS_UNKNOWN`, `PUBLIC_KEY_NOT_FOUND`, `PUBLIC_KEY_INVALID`, `CREDENTIALS_REQUIRED`, `ELEVATION_REQUIRED`, `SUDO_UNAVAILABLE`, `OPENSSH_SOURCE_UNAVAILABLE`, `BOOTSTRAP_FAILED`, `SSH_NOT_READY`.

**Idempotencia:** `force=false` y SSH listo → no-op. `force=true` → reaplica; los pasos reportan `changed`/`unchanged`.

---

### 10.14 `vm_bootstrap_status` — L0

**Firma**

```python
def vm_bootstrap_status(machine: str) -> dict
```

**Contrato**

1. Resolver VM y capacidades.
2. Si SSH no está listo → devolver `ssh_ready=false` + `next_actions`; no ejecutar nada.
3. Si SSH está listo, ejecutar solo lecturas:
   - Linux: `systemctl is-active ssh/sshd`, `is-enabled`, `ss -ltn`, `test -f`, `wc -l`, `sshd -t`, `grep` de configuración.
   - Windows: `Get-Service sshd`, `Get-NetTCPConnection -LocalPort 22`, `Test-Path` de claves, `Get-ItemProperty` de `DefaultShell`.
4. No leer el contenido de claves; solo fingerprints.

**Retorno**

```json
{
  "ok": true,
  "machine": "ubuntu-vm",
  "ssh_ready": true,
  "service": {"name": "ssh", "active": true, "enabled": true},
  "port_22_listening": true,
  "authorized_keys": {
    "path": "/home/carlos/.ssh/authorized_keys",
    "exists": true,
    "lines": 1,
    "fingerprints": ["SHA256:…"]
  },
  "sshd_config": {
    "valid": true,
    "password_authentication": false,
    "pubkey_authentication": true
  },
  "warnings": []
}
```

**Errores:** `SSH_NOT_READY`, `COMMAND_FAILED`, `TIMEOUT`.

---

### 10.15 `vbox_guest_additions_media` — L1

**Firma**

```python
def vbox_guest_additions_media(
    machine: str,
    action: str = "mount",
    confirm: bool = False,
) -> dict
```

**Parámetros**

| Nombre | Validación |
|---|---|
| `action` | `mount` o `unmount`. |
| `confirm` | Obligatorio `true`. |

**Contrato**

1. `require_confirmation`.
2. Resolver VM.
3. Exigir `poweroff` o `saved`; si `running` → `VM_MUST_BE_OFF` con secuencia `vbox_stop → media → vbox_start`.
4. Resolver ISO:
   - `Default Guest Additions ISO`.
   - Fallback: `Path(VBoxManage).parent / "VBoxGuestAdditions.iso"`.
   - Si no existe → `GA_ISO_NOT_FOUND`.
5. **Mount**:
   - Buscar slot `emptydrive` o `none` en controlador IDE/SATA.
   - Si no hay → `NO_DVD_SLOT`.
   - `storageattach <ref> --storagectl=<ctl> --port=<p> --device=<d> --type=dvddrive --medium=additions`.
   - Si ya está montada → `already_mounted=true`.
6. **Unmount**:
   - Buscar el slot cuyo medium sea la ISO de GA.
   - `storageattach ... --medium=emptydrive`.
   - Si no está → `already_unmounted=true`.

**Retorno**

```json
{
  "ok": true,
  "machine": "ubuntu-vm",
  "mounted": true,
  "already_mounted": false,
  "iso_path": "C:\\Program Files\\Oracle\\VirtualBox\\VBoxGuestAdditions.iso",
  "storagectl": "IDE",
  "port": 0,
  "device": 0,
  "guest_hint": "Linux: /dev/sr0; Windows: letra asignada al arrancar"
}
```

**Errores:** `VM_MUST_BE_OFF`, `GA_ISO_NOT_FOUND`, `NO_DVD_SLOT`, `VBOX_ERROR`, `VM_BUSY`.

**Nota:** `status` NO se incluye aquí; usar `vbox_get_vm_info` o `vm_probe` para evitar una tool L1 de solo lectura.

---

### 10.16 `vm_install_guest_additions` — L1

**Firma**

```python
def vm_install_guest_additions(
    machine: str,
    channel: str = "auto",
    username: str = "",
    password_b64: str = "",
    domain: str = "",
    force: bool = False,
    dry_run: bool = False,
    confirm: bool = False,
    timeout_seconds: int = 600,
) -> dict
```

**Precondiciones**

1. VM `running`; si no → `VM_NOT_RUNNING` con secuencia `mount → start → install`.
2. ISO de GA montada; si no → `GA_ISO_NOT_MOUNTED`.
3. Canal disponible:
   - SSH listo, o
   - GA listo + credenciales.
   - Si no → `NO_CHANNEL` / `MANUAL_REQUIRED`.

**Contrato**

1. `require_confirmation`.
2. Detectar OS.
3. Si GA ya está en la versión del host y `force=false` → `already_installed=true`.
4. Si `dry_run` → devolver comandos/scripts y `would_run`; no ejecutar.
5. **SSH**:
   - Windows: localizar CD-ROM, ejecutar `VBoxWindowsAdditions.exe /S`, verificar elevación.
   - Linux: instalar dependencias best-effort, montar `/dev/sr0`, ejecutar `VBoxLinuxAdditions.run --nox11`, desmontar.
6. **Guestcontrol** (solo upgrade/reparación):
   - `guestcontrol <ref> updatega --source=<iso>` con credenciales.
7. Verificar `vboxadd`/`vboxguest` o `VBoxService`.
8. Devolver `ga_before`, `ga_after`, `reboot_required`.

**Windows**

- Elevación: `whoami /groups` debe incluir nivel alto o `Administrator`.
- Unidad CD: `Get-CimInstance Win32_CDROMDrive` con `VolumeName` de GA.
- Instalador: `<drive>:\VBoxWindowsAdditions.exe /S`.
- `reboot_required=true`.

**Linux**

- Root o sudo; si no → `SUDO_UNAVAILABLE`.
- Dependencias:
  - Debian/Ubuntu: `build-essential dkms linux-headers-$(uname -r)`.
  - Fedora: `gcc make kernel-devel kernel-headers dkms`.
  - RHEL/CentOS: equivalente con `yum`.
- Montaje: `mount /dev/sr0 <tmpdir>`; fallback `mount -o loop`.
- Ejecutar `VBoxLinuxAdditions.run --nox11`.
- Verificar `systemctl is-active vboxadd` o módulo `vboxguest`.
- `reboot_required=true` si el servicio no está activo.

**Retorno**

```json
{
  "ok": true,
  "machine": "ubuntu-vm",
  "channel": "ssh",
  "method": "installer",
  "ga_before": {"runlevel": 0, "version": null},
  "ga_after": {"runlevel": 1, "version": "7.2.2"},
  "already_installed": false,
  "reboot_required": true,
  "installer_output": "…",
  "warnings": [],
  "next_actions": ["vbox_restart"]
}
```

**Errores:** `VM_NOT_RUNNING`, `GA_ISO_NOT_MOUNTED`, `GA_ISO_NOT_FOUND`, `ELEVATION_REQUIRED`, `SUDO_UNAVAILABLE`, `DEPENDENCIES_FAILED`, `GA_INSTALL_FAILED`, `GA_UPDATE_FAILED`, `NO_CHANNEL`, `MANUAL_REQUIRED`.

**Idempotencia:** misma versión y `force=false` → `already_installed=true`. `force=true` → reinstala.

---

## 11. Contrato de scripts de bootstrap

### 11.1 Marcadores

Los scripts DEBEN emitir líneas:

```text
MCP_STEP:<id>:<status>
MCP_RESULT:<json>
```

`status` ∈ `ok`, `skipped`, `changed`, `failed`.

**BS-01:** El runner DEBE parsear los marcadores y devolver `steps`.  
**BS-02:** Si no hay `MCP_RESULT`, el runner DEBE usar el código de salida y el final de `stdout/stderr`.

### 11.2 Códigos de salida

| Código | Significado |
|---|---|
| 0 | Éxito |
| 10 | Elevación requerida (Windows) |
| 11 | OpenSSH Server no disponible (Windows) |
| 12 | Servicio `sshd` no arranca |
| 13 | Instalación de clave fallida |
| 14 | Configuración `sshd_config` inválida |
| 20 | Error inesperado |
| 21 | Gestor de paquetes no soportado (Linux) |
| 22 | Instalación de OpenSSH fallida (Linux) |
| 23 | `sudo` no disponible o password incorrecta |
| 24 | Instalación de clave fallida (Linux) |
| 25 | `sshd -t` falla |
| 26 | Servicio SSH no arranca |

### 11.3 Idempotencia

- Instalar OpenSSH solo si falta.
- Crear regla de firewall solo si falta.
- Añadir clave solo si no está presente (comparar fingerprint).
- Escribir drop-in solo si el contenido difiere.
- Hacer backup de `sshd_config` antes de modificarlo.
- Reiniciar `sshd` solo si hubo cambios o si el servicio no está activo.

### 11.4 Verificación

- Windows: `Get-Service sshd` = `Running`; `Get-NetTCPConnection -LocalPort 22 -State Listen`.
- Linux: `systemctl is-active ssh/sshd`; `ss -ltn` con puerto 22; `sshd -t`.
- SSH final: `echo MCP_SSH_OK` con reintentos.

---

## 12. Guest Additions — reglas adicionales

| ID | Regla |
|---|---|
| GA-10 | `guestcontrol` exige GA. Sin GA no se puede ejecutar nada en el guest por este canal. |
| GA-11 | Sin SSH y sin GA, la automatización total NO es posible; la tool DEBE devolver `MANUAL_REQUIRED` con pasos de consola. |
| GA-12 | La ISO de GA DEBE montarse con la VM apagada. |
| GA-13 | La instalación de GA DEBE ejecutarse con la VM encendida y la ISO montada. |
| GA-14 | La tool NO DEBE reiniciar la VM; DEBE devolver `reboot_required=true` y `next_actions=["vbox_restart"]`. |
| GA-15 | En Windows, la instalación requiere elevación; el usuario recomendado es `Administrator`. |
| GA-16 | En Linux, la instalación requiere root o sudo y headers del kernel. |
| GA-17 | `updatega` solo se usa si GA ya está operativo; no sirve para una instalación desde cero. |

---

## 13. Modelo de errores

### 13.1 Envelope operativo

```json
{
  "ok": false,
  "error": "VM_NOT_RUNNING",
  "message": "La VM 'ubuntu-vm' está en estado 'poweroff'.",
  "details": {"machine": "ubuntu-vm", "state": "poweroff"},
  "next_actions": ["vbox_start(machine='ubuntu-vm')"]
}
```

### 13.2 Catálogo

| Código | Causa | `next_actions` típicas |
|---|---|---|
| `VBOX_NOT_FOUND` | `VBoxManage` no instalado/localizado | Instalar VirtualBox o definir `VBOXMANAGE_PATH`. |
| `VBOX_ERROR` | Fallo de `VBoxManage` | Revisar `details.vbox_error`; verificar VM y usuario. |
| `TIMEOUT` | Proceso excedió el timeout | Aumentar timeout o revisar la VM. |
| `VM_NOT_FOUND` | Alias inexistente | Usar un alias de `machines.json`. |
| `VM_NOT_MAPPED` | Falta `vbox_vm`/`vbox_uuid` | Añadir el campo a la entrada del alias. |
| `VM_AMBIGUOUS` | `vbox_uuid` y `vbox_vm` no coinciden | Corregir la configuración. |
| `VM_NOT_RUNNING` | Operación requiere VM encendida | `vbox_start`. |
| `VM_MUST_BE_OFF` | Operación requiere VM apagada | `vbox_stop`; luego reintentar. |
| `VM_PAUSED` | VM pausada | `vbox_stop(force=true)`. |
| `VM_BUSY` | Lock no adquirido | Reintentar cuando termine la operación. |
| `START_TIMEOUT` | La VM no llegó a `running` | Revisar consola, recursos, Hyper-V/VT-x. |
| `STOP_TIMEOUT` | La VM no se apagó | Reintentar con `force=true`. |
| `RESTART_ABORTED` | Falló el stop | Revisar estado; no se inició. |
| `RESTART_PARTIAL` | Falló el start | Revisar estado; `vbox_start`. |
| `SCREENSHOT_FAILED` | `screenshotpng` falló | Verificar VM encendida y sesión gráfica. |
| `SCREENSHOT_INVALID` | PNG inválido | Revisar el archivo generado. |
| `PATH_REJECTED` | Ruta fuera de política | Usar `logs/evidence` o la raíz del proyecto. |
| `SSH_NOT_READY` | SSH no responde | `vm_enable_ssh` o revisar red/servicio. |
| `SSH_ALIAS_NOT_FOUND` | Alias no está en `~/.ssh/config` | Añadirlo manualmente. |
| `SSH_HOST_KEY_UNKNOWN` | Host key no aceptada | Aceptar la clave manualmente. |
| `SSH_AUTH_FAILED` | Autenticación SSH fallida | Revisar clave/usuario. |
| `SSH_TIMEOUT` | Conexión SSH agotada | Revisar red y firewall. |
| `GA_UNAVAILABLE` | Guest Additions no operativo | Instalar GA; sin GA no hay `guestcontrol`. |
| `GA_ISO_NOT_FOUND` | ISO de GA ausente | Instalar VirtualBox o definir la ruta. |
| `GA_ISO_NOT_MOUNTED` | ISO no adjunta | `vbox_guest_additions_media(action=mount)`. |
| `NO_DVD_SLOT` | Sin slot DVD libre | Añadir controlador IDE o liberar un slot. |
| `DEPENDENCIES_FAILED` | Faltan headers/compilador | Instalar dependencias y reintentar. |
| `GA_INSTALL_FAILED` | Instalador de GA falló | Revisar `installer_output`; consola. |
| `GA_UPDATE_FAILED` | `updatega` falló | Revisar GA y credenciales. |
| `CREDENTIALS_REQUIRED` | Faltan usuario/password para GC | Enviar `username` y `password_b64`. |
| `INVALID_CREDENTIALS` | Logon fallido en GC | Revisar usuario/dominio/password. |
| `ELEVATION_REQUIRED` | Windows sin token elevado | Usar `Administrator` o desactivar UAC para la cuenta. |
| `SUDO_UNAVAILABLE` | Linux sin root/sudo | Usar root o conceder sudo. |
| `OS_UNKNOWN` | No se pudo inferir el OS | Añadir `"os"` a `machines.json`. |
| `UNSUPPORTED_SHELL` | Shell incompatible con OS | Usar `powershell`/`cmd` o `bash`/`sh`. |
| `UNSUPPORTED_OS` | OS no soportado por la tool | Implementar soporte o usar consola. |
| `PUBLIC_KEY_NOT_FOUND` | No hay `.pub` en `~/.ssh` | Generar una clave o pasar `public_key`. |
| `PUBLIC_KEY_INVALID` | Clave con formato inválido | Revisar la clave pública. |
| `OPENSSH_SOURCE_UNAVAILABLE` | Windows sin FoD/Internet | Instalar OpenSSH Server manualmente. |
| `SERVICE_START_FAILED` | Servicio no arranca | Revisar logs del servicio. |
| `CONFIG_INVALID` | `sshd_config` inválido | Revisar `sshd -t` y el backup. |
| `BOOTSTRAP_FAILED` | Script de bootstrap falló | Revisar `steps` y `output_tail`. |
| `NO_CHANNEL` | Sin SSH ni GC | Encender VM, instalar GA o habilitar SSH. |
| `MANUAL_REQUIRED` | Sin canal automatizable | Seguir pasos de consola. |
| `COMMAND_FAILED` | Comando remoto con rc ≠ 0 | Revisar `return_code` y `stderr`. |
| `INTERNAL_ERROR` | Error no clasificado | Revisar logs del MCP. |

**ERR-01:** Los mensajes DEBEN ser accionables y en español.  
**ERR-02:** `details` NO DEBE contener secretos.  
**ERR-03:** `next_actions` DEBE usar nombres de tools existentes y parámetros válidos.

---

## 14. Auditoría y observabilidad

- Logs JSONL en `logs/`.
- Nivel INFO para operaciones exitosas; WARNING para degradación; ERROR para fallos.
- No registrar:
  - Password ni `password_b64`.
  - Contenido de claves privadas.
  - `stdout`/`stderr` completos.
  - Texto de comandos.
- Sí registrar:
  - Tool, nivel, máquina, canal, OS, usuario, dominio.
  - `cmd_sha256`, longitud, rc, duración, timeout.
  - Estado final de la VM.
- `logs/evidence/` para capturas y descargas; ignorado por Git.

---

## 15. Límites y timeouts

| Operación | Default | Rango |
|---|---|---|
| `vbox_list_vms` | 30 s | 10–120 s |
| `vbox_get_vm_info` | 20 s | 10–60 s |
| `vm_probe` | 20 s total | 10–30 s |
| `vbox_start` | 120 s | 30–600 s |
| `vbox_stop` | 120 s | 30–600 s |
| `vbox_restart` | 120 s + 120 s | 30–600 s cada uno |
| `vm_exec` | 60 s | 1–600 s |
| `vm_upload`/`vm_download` | 120 s | 10–600 s |
| `vm_enable_ssh` | 600 s | 60–1800 s |
| `vm_install_guest_additions` | 600 s | 60–1800 s |
| `guestcontrol` | `timeout_seconds * 1000` | ≤ 1 800 000 ms |

**LIM-01:** La salida DEBE truncarse a `MAX_OUTPUT_CHARS`; indicar `truncated=true`.  
**LIM-02:** Los timeouts de red DEBEN ser independientes del timeout del proceso.

---

## 16. Compatibilidad y migración

- **COMP-01:** Las 156 tools existentes NO DEBEN cambiar de firma ni de comportamiento.
- **COMP-02:** `machines.json` sin campos VBox DEBE cargar; las tools SSH funcionan; las tools VBox devuelven `VM_NOT_MAPPED`.
- **COMP-03:** `opencode.json` puede mantener 120000, pero el bootstrap puede agotar el timeout; se recomienda 600000.
- **COMP-04:** `core/config.py` DEBE validar los campos nuevos sin romper los antiguos.
- **COMP-05:** `test_constants_sync` DEBE pasar con las 16 tools nuevas.
- **COMP-06:** El README DEBE indicar 172 tools.

---

## 17. Criterios de aceptación

- [ ] **AC-01:** `vbox_list_vms` lista las 4 VMs con UUID y estado correctos.
- [ ] **AC-02:** `vbox_get_vm_info` parsea `VMState`, `ostype`, NICs y storage.
- [ ] **AC-03:** `vbox_stop` sin L2 devuelve `dry_run` y NO ejecuta `VBoxManage`.
- [ ] **AC-04:** `vbox_screenshot` escribe solo en `logs/evidence` y no sobrescribe.
- [ ] **AC-05:** `vm_probe` con VM apagada no intenta SSH.
- [ ] **AC-06:** `vm_exec` con `auto` solo hace fallback ante rc 255.
- [ ] **AC-07:** `vm_enable_ssh` con `dry_run=true` no modifica la VM.
- [ ] **AC-08:** En Windows, un `ssh_user` administrador usa `administrators_authorized_keys`.
- [ ] **AC-09:** En Linux, se escribe el drop-in y `sshd -t` pasa.
- [ ] **AC-10:** `vbox_guest_additions_media` monta con `--medium=additions` y desmonta con `emptydrive`.
- [ ] **AC-11:** `vm_install_guest_additions` instala por SSH y actualiza por `updatega` cuando GA ya existe.
- [ ] **AC-12:** Ningún secreto aparece en logs ni en retornos.
- [ ] **AC-13:** Las 172 tools están registradas y declaradas.
- [ ] **AC-14:** `pytest` completo pasa.

---

## 18. Especificación de pruebas

### 18.1 Archivos

| Archivo | Cobertura |
|---|---|
| `tests/test_vbox.py` | Parser `showvminfo`, `list vms`, resolución, estados, locks, screenshot, L2 dry-run. |
| `tests/test_channels.py` | Capacidades, router, args de `guestcontrol`, fallback 255, credenciales. |
| `tests/test_secrets_keys.py` | `password_b64`, temporales, redacción, claves públicas. |
| `tests/test_bootstrap.py` | Render Windows/Linux, marcadores, idempotencia, dry-run, `vm_enable_ssh`. |
| `tests/test_guest_additions.py` | Mount/unmount, slots, `--medium=additions`, instalación/upgrade, errores. |

### 18.2 Casos obligatorios

- Parser con salida real de `showvminfo` (incluye `VMState`, `ostype`, storage, shares).
- `VMState` ausente o desconocido → `unknown`, sin excepción.
- `GuestAdditionsRunLevel` ausente → `null`.
- `vbox_uuid` con precedencia sobre `vbox_vm`.
- `vbox_stop` incompleto → `dry_run` y mock de `run_vbox` no llamado.
- `vm_exec` SSH rc 255 → fallback GC; rc 1 → sin fallback.
- `guestcontrol` sin credenciales → `CREDENTIALS_REQUIRED`.
- Password temporal borrado en éxito y en error.
- `vm_download` con archivo existente → `PATH_REJECTED`.
- `vbox_screenshot` con nombre inválido → `PATH_REJECTED`.
- `vm_enable_ssh` SSH ya listo + `force=false` → no-op.
- `vm_install_guest_additions` sin ISO → `GA_ISO_NOT_MOUNTED`.
- `vbox_guest_additions_media` con VM encendida → `VM_MUST_BE_OFF`.
- Render Windows: `administrators_authorized_keys` para admin.
- Render Linux: drop-in y `sshd -t`.
- Constantes: las 16 tools están en L0/L1/L2.

### 18.3 Integración

- Marcadas `@pytest.mark.integration`; requieren VMs reales.
- NO se ejecutan por defecto en CI.
- Solo con autorización explícita y credenciales.

---

## 19. Riesgos y limitaciones

| Riesgo | Impacto | Mitigación |
|---|---|---|
| Guest Additions ausente | Sin `guestcontrol` | Montar ISO e instalar por SSH o consola; `MANUAL_REQUIRED`. |
| Sin SSH y sin GA | Sin automatización total | Documentar; Fase 4B con `unattended install`. |
| Windows con UAC | `Add-WindowsCapability` falla | Usar `Administrator` integrado; `ELEVATION_REQUIRED`. |
| Windows sin Internet/FoD | OpenSSH no instalable | Fuente offline o instalación manual. |
| Linux sin sudo | Bootstrap falla | `SUDO_UNAVAILABLE`; usar root. |
| Faltan headers del kernel | GA no compila | `DEPENDENCIES_FAILED`; instalar deps. |
| Host key desconocida | SSH no verifica | Aceptar manualmente; `SSH_HOST_KEY_UNKNOWN`. |
| `VBoxManage` con otro usuario | VMs no visibles | Mismo usuario o `VBOX_USER_HOME`. |
| Timeout de OpenCode | Bootstrap cortado | `timeout: 600000`. |
| VM pausada | Stop/start no directo | `force=true` documentado. |

---

## 20. Fase 4B — fuera de alcance

Se documenta para evitar perder el diseño:

- `vbox_create_vm`: crear VM con `createvm`, `modifyvm`, `storagectl`, `createhd`, `storageattach`.
- `vbox_unattended_install`: `VBoxManage unattended install --install-additions --additions-iso=...`.
- Nivel L2 `ACK_IRREVERSIBLE`; puede sobrescribir el disco.
- No se implementa en esta fase.

---

## Apéndice A — Hechos verificados del host

### A.1 VirtualBox

| Dato | Valor |
|---|---|
| Versión | `7.2.2r170484` |
| Ruta | `C:\Program Files\Oracle\VirtualBox\VBoxManage.exe` |
| En PATH | No |
| ISO de GA | `C:\Program Files\Oracle\VirtualBox\VBoxGuestAdditions.iso` |
| Tamaño ISO | `53 135 360` bytes |
| Carpeta de VMs | `C:\Users\ASUS\VirtualBox VMs` |

### A.2 VMs

| VM | UUID | `ostype` | Estado | RAM | CPUs | NICs | Storage |
|---|---|---|---|---|---|---|---|
| `Winserv26-2` | `4941d79e-0925-49e7-a167-83317a24d12c` | `Windows Server 2022 (64-bit)` | `poweroff` | 8192 | 4 | 1 hostonly, 2 nat | SATA-0-0 HDD; SATA-1-0 libre |
| `win11lab26-2` | `543e29a0-f51e-4c0d-8729-bb69b6d1419f` | `Windows 11 (64-bit)` | `poweroff` | 8196 | 4 | 1 hostonly, 2 nat | SATA-0-0 HDD; SATA-1-0 libre |
| `linuxmintxfce` | `be5885ce-e781-4865-9298-a2bbab5c7819` | `Ubuntu (64-bit)` | `poweroff` | 2048 | 1 | 1 nat, 2 hostonly | IDE-0-0 `emptydrive`; SATA-0-0 HDD |
| `ubuntu-server` | `c14b7f69-61ea-4c53-b767-f3627bf2dba0` | `Ubuntu (64-bit)` | `poweroff` | 2048 | 1 | 1 nat, 2 hostonly | IDE-0-0 libre; SATA-0-0 HDD |

### A.3 Red host-only

| Dato | Valor |
|---|---|
| Nombre | `VirtualBox Host-Only Ethernet Adapter` |
| GUID | `b615c242-8522-455c-9b65-6015b1a2a7e5` |
| IP | `192.168.10.1/24` |
| DHCP | Deshabilitado |

### A.4 Formato de `showvminfo --machinereadable`

Claves relevantes confirmadas:

```text
name="ubuntu-server"
UUID="c14b7f69-61ea-4c53-b767-f3627bf2dba0"
ostype="Ubuntu (64-bit)"
memory=2048
cpus=1
VMState="poweroff"
storagecontrollername0="IDE"
storagecontrollertype0="PIIX4"
"IDE-0-0"="none"
"SATA-0-0"="C:\\Users\\ASUS\\VirtualBox VMs\\ubuntu-server\\ubuntu-server.vdi"
```

Notas:

- `VMState` es la clave de estado, no `state`.
- `GuestAdditionsRunLevel`/`GuestAdditionsVersion` pueden estar ausentes con la VM apagada.
- Los valores con espacios van entre comillas; los numéricos no.

### A.5 Sintaxis de `guestcontrol`

```text
VBoxManage guestcontrol <vm> run
  --exe=<exe> --username=<user> --passwordfile=<file> --domain=<dom>
  --timeout=<ms> --wait-stdout --wait-stderr -- <args...>

VBoxManage guestcontrol <vm> copyto
  --username=<user> --passwordfile=<file> --domain=<dom>
  <host-source> <guest-destination>

VBoxManage guestcontrol <vm> copyfrom
  --username=<user> --passwordfile=<file> --domain=<dom>
  --no-replace <guest-source> <host-destination>

VBoxManage guestcontrol <vm> updatega
  --source=<ga.iso> --wait-start
```

### A.6 Sintaxis de `storageattach`

```text
VBoxManage storageattach <vm> --storagectl=<ctl> --port=<p> --device=<d>
  --type=dvddrive --medium=additions
```

`--medium=additions` adjunta la ISO de GA por defecto.

---

## Apéndice B — Diferencias de configuración

### B.1 `config/machines.json`

Añadir a cada entrada:

```json
"vbox_vm": "<nombre>",
"vbox_uuid": "<uuid>",
"vbox_gc_user": "<usuario>",
"vbox_gc_domain": ""
```

Mapeo:

| Alias | `vbox_vm` | `vbox_uuid` |
|---|---|---|
| `win11-vm` | `win11lab26-2` | `543e29a0-f51e-4c0d-8729-bb69b6d1419f` |
| `winserver-vm` | `Winserv26-2` | `4941d79e-0925-49e7-a167-83317a24d12c` |
| `mint-vm` | `linuxmintxfce` | `be5885ce-e781-4865-9298-a2bbab5c7819` |
| `ubuntu-vm` | `ubuntu-server` | `c14b7f69-61ea-4c53-b767-f3627bf2dba0` |

### B.2 `opencode.json`

```diff
-      "timeout": 120000
+      "timeout": 600000
```

### B.3 `.gitignore`

```diff
+logs/evidence/
```

### B.4 `README.md`

- Cambiar “156 tools” por “172 tools”.
- Añadir secciones de VirtualBox, bootstrap y GA.
- Documentar requisitos y limitaciones.

---

## Apéndice C — Glosario

| Término | Definición |
|---|---|
| **Alias** | Clave de `machines.json` que identifica una VM lógica. |
| **VM ref** | UUID o nombre con el que `VBoxManage` identifica la VM. |
| **Canal** | Mecanismo de ejecución: SSH, `guestcontrol` o lifecycle. |
| **GA** | Guest Additions de VirtualBox. |
| **L0/L1/L2** | Niveles de seguridad: lectura, destructivo, irreversible. |
| **dry_run** | Retorno de previsualización sin ejecutar cambios. |
| **`password_b64`** | Password codificada en base64 UTF-8, enviada por llamada. |
| **Host key** | Clave pública del servidor SSH; debe estar en `known_hosts`. |
| **FoD** | Features on Demand de Windows; fuente de OpenSSH Server. |
