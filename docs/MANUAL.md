# Manual de Operación y Referencia — Pepper v1.5.1

Guía práctica y completa para instalar, configurar, operar y escalar **Pepper**, un orquestador y gestor de configuración ligero escrito en Go (4 binarios estáticos, una sola dependencia externa: `gopkg.in/yaml.v3`), con transporte **mTLS 1.3** nativo, enrolamiento por **CSR** y grupos autoritativos en el Master.

---

## Tabla de Contenidos

1. [Arquitectura y los 4 binarios](#1-arquitectura-y-los-4-binarios)
2. [Instalación desde cero (Master y Minion)](#2-instalación-desde-cero-master-y-minion)
3. [Referencia de configuración](#3-referencia-de-configuración)
4. [Seguridad, PKI, Enrolamiento y Llaves](#4-seguridad-pki-enrolamiento-y-llaves)
5. [Targeting (Selección de nodos)](#5-targeting-selección-de-nodos)
6. [Referencia de comandos CLI (`pepper` y `pepper-call`)](#6-referencia-de-comandos-cli-pepper-y-pepper-call)
7. [Grains y Pillars](#7-grains-y-pillars)
8. [Estados (`.pps`, `top.pps` y Catálogo de Módulos)](#8-estados-pps-toppps-y-catálogo-de-módulos)
9. [Auto-actualización de Minions (`minion.upgrade`)](#9-auto-actualización-de-minions-minionupgrade)
10. [Escalabilidad, Caché, Logs y Métricas Prometheus](#10-escalabilidad-caché-logs-y-métricas-prometheus)
11. [Solución de problemas frecuentes (Troubleshooting)](#11-solución-de-problemas-frecuentes-troubleshooting)

---

## 1. Arquitectura y los 4 binarios

Pepper usa una arquitectura simétrica de **4 binarios estáticos**:

```text
                       Unix Socket (0600)                      mTLS 1.3 Persistente (multiplexado)
  [ pepper (CLI) ] <------------------------> [ pepper-master ] <==================================> [ pepper-minion ]
                      NDJSON Streaming          :9000 (mTLS)                                              |
                                                :9001 (/enroll)                                           | (lock compartido)
                                                :9105 (/metrics opcional)                                 v
                                                                                                   [ pepper-call ]
                                                                                                (ejecución local pull)
```

| Binario | Dónde corre | Qué hace |
| :--- | :--- | :--- |
| **`pepper-master`** | Servidor Master | Demonio central: gestiona la CA y certificados mTLS 1.3, recibe enrolamientos CSR, mantiene túneles persistentes multiplexados con los minions, resuelve `groups.yaml`/Pillars/estados `.pps`, persiste el historial de jobs y expone `/metrics` (opcional). |
| **`pepper`** | Servidor Master | CLI de control que habla con `pepper-master` por socket Unix local (`/run/pepper/pepper.sock`). Muestra resultados en tiempo real (streaming NDJSON) con colores tipo SaltStack, JSON o NDJSON. |
| **`pepper-minion`** | Cada nodo gestionado | Agente liviano con túnel mTLS 1.3 persistente hacia el Master. Ejecuta comandos concurrentes sin bloquearse (`request_id`), reconecta con backoff + jitter, renueva su certificado automáticamente y soporta auto-actualización verificada. |
| **`pepper-call`** | Cada nodo gestionado | Utilidad local bajo demanda (equivalente a `salt-call`): descarga su plan compilado desde el Master por mTLS (`FETCH_PLAN`) y lo aplica localmente respetando el lock anti-concurrencia. |

---

## 2. Instalación desde cero (Master y Minion)

### Estructura en el Master

```text
/usr/local/bin/
├── pepper-master
└── pepper

/opt/pepper/
├── pepper-master.yaml      # Configuración principal
├── groups.yaml             # Definición de grupos (@infra, @webservers, etc.)
├── certs/                  # Auto-creado (0700): ca.crt, ca.key, server.crt, server.key, pending/, accepted/
├── states/                 # Manifiestos .pps, top.pps y archivos pepper://...
└── pillars/                # Variables/secretos YAML (common.yaml, groups/, minions/)

/run/pepper/pepper.sock     # Auto-creado (0600): socket Unix del CLI
/var/log/pepper/master.log  # Log opcional en disco
/var/cache/pepper/jobs/     # Historial persistente de jobs por minion
/var/lib/pepper/releases/   # Opcional: binarios por versión/arquitectura para minion.upgrade
```

**Pasos en el Master:**

```bash
sudo mkdir -p /opt/pepper/{states,pillars/groups,pillars/minions} /var/lib/pepper/releases
sudo install -m 0755 pepper-master pepper /usr/local/bin/
sudo cp pepper-master.yaml.example /opt/pepper/pepper-master.yaml
sudo cp groups.yaml.example /opt/pepper/groups.yaml

# Edita cert_sans con el hostname/IP real del Master
sudo nano /opt/pepper/pepper-master.yaml

# Instala y arranca el servicio systemd
sudo cp contrib/systemd/pepper-master.service /etc/systemd/system/
sudo systemctl daemon-reload
sudo systemctl enable --now pepper-master

# Obtén la huella SHA-256 de tu Root CA (para master_finger en los minions)
sudo pepper key finger
```

### Estructura en cada Minion

```text
/usr/local/bin/
├── pepper-minion
└── pepper-call

/opt/pepper/
├── pepper-minion.yaml      # Configuración compartida por pepper-minion y pepper-call
└── certs/                  # Auto-creado: client.key (0600), client.crt, ca.crt

/var/log/pepper/minion.log  # Log opcional en disco
```

**Pasos en cada Minion:**

```bash
sudo mkdir -p /opt/pepper
sudo install -m 0755 pepper-minion pepper-call /usr/local/bin/
sudo cp pepper-minion.yaml.example /opt/pepper/pepper-minion.yaml

# Edita master_host, enroll_url, minion_id y master_finger
sudo nano /opt/pepper/pepper-minion.yaml

# Instala y arranca el servicio systemd
sudo cp contrib/systemd/pepper-minion.service /etc/systemd/system/
sudo systemctl daemon-reload
sudo systemctl enable --now pepper-minion
```

### Puertos de red (Firewall)

| Puerto | Protocolo | Dirección | Uso |
| :--- | :--- | :--- | :--- |
| **`9000/tcp`** | mTLS 1.3 | Minion → Master | Túnel persistente de comandos, `FETCH_PLAN`, `RENEW_CERT` y `minion.upgrade`. |
| **`9001/tcp`** | HTTP o HTTPS | Minion → Master | Enrolamiento inicial de CSR (`/enroll`). Solo se usa la primera vez que nace un minion. |
| **`9105/tcp`** *(opcional)* | HTTP | Prometheus → Master | Endpoint `/metrics` (solo si configuras `metrics_addr`). Recomendado enlazar a `127.0.0.1` o red privada. |

> **Ventaja frente a SSH/Ansible:** No necesitas abrir **ningún puerto entrante** en los minions; ellos siempre inician la conexión saliente hacia el Master (funciona detrás de NAT/firewalls).

---

## 3. Referencia de configuración

### `pepper-master.yaml`

Ubicación buscada: `./pepper-master.yaml`, luego `/opt/pepper/pepper-master.yaml`.

| Parámetro | Default | Descripción |
| :--- | :--- | :--- |
| `master_host` | `"0.0.0.0"` | Interfaz de escucha para mTLS y enroll. |
| `master_port` | `9000` | Puerto TCP mTLS 1.3 para minions y `pepper-call`. |
| `enroll_port` | `9001` | Puerto HTTP/HTTPS para `POST /enroll`. |
| `enroll_token` | `""` | Secreto compartido para auto-enrolamiento sin aprobación manual. Vacío = aprobación manual estricta. |
| `enroll_tls` | `false` | Sirve `/enroll` sobre HTTPS (TLS 1.3). Recomendado cuando usas `enroll_token`. |
| `socket_path` | `"/run/pepper/pepper.sock"` | Socket Unix local para el CLI `pepper` (también sobreescribible con `PEPPER_SOCKET`). |
| `cert_dir` | `"/opt/pepper/certs"` | Almacén PKI (`ca.*`, `server.*`, `pending/`, `accepted/`). |
| `cert_sans` | `[]` | Lista de DNS e IPs válidas en `server.crt` (siempre incluye `localhost`, `pepper-master`, `127.0.0.1`). **Obligatorio** agregar el hostname/IP con el que conectan los minions. |
| `state_tree` | `"/opt/pepper/states"` | Raíz de manifiestos `.pps`, `top.pps` y archivos `pepper://...`. |
| `pillar_roots` | `"/opt/pepper/pillars"` | Raíz de Pillars YAML. |
| `groups_file` | `./groups.yaml` o `/opt/pepper/groups.yaml` | Archivo de nodegroups autoritativos (recargado en caliente). |
| `nodegroups` | `{}` | Nodegroups inline opcionales (se mezclan con `groups_file`). |
| `jobs_dir` | `"/var/cache/pepper/jobs"` | Directorio del historial de jobs (`<jid>/meta.json` + `<minion_id>.json`). |
| `jobs_retention` | `200` | Cantidad máxima de jobs históricos conservados antes de podar los más antiguos. |
| `heartbeat_seconds` | `30` | Intervalo de latidos de aplicación (`__pepper.heartbeat`) para detectar caídas silenciosas de NAT/firewall. `-1` lo desactiva. |
| `max_pending_csrs` | `100` | Tope de CSRs pendientes sin aprobar en `pending/`. Súbelo para despliegues masivos con Terraform/cloud-init. |
| `max_concurrent_targets` | `0` | Tope global de minions en paralelo si no pasas `--batch` (o si `--batch` es mayor). `0` = sin límite. |
| `metrics_addr` | `""` | Dirección HTTP para `/metrics` Prometheus (ej. `"127.0.0.1:9105"`). Vacío = desactivado. |
| `releases_dir` | `"/var/lib/pepper/releases"` | Carpeta donde colocas los binarios por versión/arquitectura para `minion.upgrade`. |
| `auto_upgrade_minions` | `false` | Si `true`, al conectarse un minion con versión distinta a la del Master se encola su actualización en segundo plano. |
| `max_concurrent_upgrades` | `5` | Concurrencia máxima para actualizaciones automáticas de fondo. |
| `log_file` | `""` | Archivo opcional de log en disco (además de `stdout`). |
| `log_level` | `"info"` | Nivel mínimo: `debug`, `info`, `warn`, `error`. |

### `pepper-minion.yaml`

Ubicación buscada: `./pepper-minion.yaml`, luego `/opt/pepper/pepper-minion.yaml`. Usado tanto por `pepper-minion` como por `pepper-call`.

| Parámetro | Default | Descripción |
| :--- | :--- | :--- |
| `master_host` | `"127.0.0.1"` | Hostname o IP del Master (debe coincidir con `cert_sans` del Master). |
| `master_port` | `9000` | Puerto mTLS 1.3 del Master. |
| `enroll_url` | `"http://127.0.0.1:9001/enroll"` | URL completa de enrolamiento inicial (`https://...` si `enroll_tls: true`). |
| `enroll_token` | `""` | Token compartido (debe coincidir con el Master si usas auto-enrolamiento). |
| `master_finger` | `""` | Huella SHA-256 de la Root CA del Master (`pepper key finger`). Evita suplantación de CA (*CA spoofing*) incluso sobre HTTP (en redes no confiables combínalo con `enroll_tls: true` para cifrar también metadatos del CSR). Vacío = modo TOFU. |
| `minion_id` | hostname del SO | Identificador único del nodo (CN del certificado, targeting y Pillars). |
| `cert_dir` | `"/opt/pepper/certs"` | Carpeta local de `client.key`, `client.crt` y `ca.crt`. |
| `state_lock_path` | `"/run/pepper/state.lock"` | Archivo `flock` para coordinar corridas concurrentes entre `pepper-minion` y `pepper-call`. |
| `allow_self_upgrade` | `false` | **Opt-in de seguridad.** Ponlo en `true` para permitir que el Master actualice el binario de este minion con `minion.upgrade`. |
| `grains` | `{}` | Mapa opcional de *grains* personalizados (ej. `role: frontend`, `rack: r1`). |
| `log_file` | `""` | Archivo de log opcional en disco. |
| `log_level` | `"info"` | Nivel mínimo: `debug`, `info`, `warn`, `error`. |

### `groups.yaml` (Grupos Autoritativos en el Master)

Los grupos se definen **exclusivamente en el Master** (un minion comprometido nunca puede auto-asignarse a un grupo sensible). Acepta IDs exactos y patrones *glob*:

```yaml
infra:
  - "dns-01"
  - "monitoring-*"

webservers:
  - "web-*"
  - "nginx-edge-01"

critical:
  - "db-*"
  - "web-01"
```

---

## 4. Seguridad, PKI, Enrolamiento y Llaves

### Cómo funciona el enrolamiento
1. La primera vez que arranca `pepper-minion`, genera localmente una llave privada **Ed25519** (`client.key`, PKCS#8, permisos `0600`) que **nunca sale del minion** (también carga sin problemas llaves RSA/ECDSA existentes de versiones previas).
2. Envía un **CSR** (Certificate Signing Request) a `enroll_url`.
3. **Modo manual (recomendado por defecto):** el Master valida la firma del CSR y lo deja en `pending/`. El minion reintenta con backoff exponencial hasta que el administrador lo apruebe.
4. **Modo zero-touch:** si `enroll_token` coincide (comparación en tiempo constante), el Master firma el certificado al instante.
5. Al recibir `ca.crt` y `client.crt`, el minion valida que `ca.crt` coincida con `master_finger` (si está configurado) y que `client.crt` encadene criptográficamente con `ca.crt`. *(Nota: fijar `master_finger` evita suplantación de CA incluso sobre HTTP; en redes no confiables habilita además `enroll_tls: true` para cifrar los metadatos del CSR y tokens).*

### Comandos de llaves en el Master

```bash
# Ver llaves aceptadas y CSRs pendientes
pepper key list

# Ver huella SHA-256 de la Root CA (master.ca), llaves aceptadas y CSRs pendientes
pepper key finger

# Aprobar y firmar un minion pendiente
pepper key accept web-01

# Rechazar un CSR pendiente O revocar un minion aceptado
# (cierra su conexión mTLS activa inmediatamente)
pepper key reject web-01
```

### Renovación automática de certificados
- **Minions:** al arrancar y cada 12 horas en segundo plano, si `client.crt` caduca en ≤ 30 días, genera una nueva llave **Ed25519** y pide un nuevo certificado sobre el túnel mTLS 1.3 existente (`RENEW_CERT`), haciendo swap atómico y reconectando sin intervención manual.
- **Master:** al arrancar, si `server.crt` caduca en ≤ 30 días, lo regenera automáticamente preservando intacta la Root CA (`ca.crt` / `ca.key`).

---

## 5. Targeting (Selección de nodos)

Todos los comandos dirigidos a minions siguen la forma `pepper '<target>' <función> [args]`:

| Sintaxis | Qué selecciona | Ejemplo |
| :--- | :--- | :--- |
| `'*'` | Todos los minions conectados | `pepper '*' test.ping` |
| `'web-01'` | Un minion exacto | `pepper 'web-01' cmd.run "uptime"` |
| `'web-*'` | Patrón *glob* sobre el `minion_id` | `pepper 'web-*' test.version` |
| `'@grupo'` | Todos los miembros de un grupo en `groups.yaml` | `pepper '@webservers' state.apply nginx` |
| `'G@clave:patrón'` | Minions cuyo *grain* coincida (case-insensitive, soporta globs) | `pepper 'G@os_family:Debian' test.ping` |
| **Compuesto** | Combina cualquier criterio con `and`, `or`, `not` y paréntesis `(...)` (acepta flag opcional `-C` estilo Salt) | `pepper '@critical and G@os:debian and not db-*' state.apply highstate --test` |

---

## 6. Referencia de comandos CLI (`pepper` y `pepper-call`)

### Flags globales de `pepper`

| Flag | Equivalente | Qué hace |
| :--- | :--- | :--- |
| `--test` | `test=True` | Modo *dry-run*: calcula y muestra cambios/diffs sin modificar el nodo. |
| `--queue` | `queue=True` | Si ya hay un `state.apply` corriendo en el minion, espera en cola en vez de fallar rápido. |
| `--async` | `async=True` | Lanza el comando en segundo plano y devuelve de inmediato un **Job ID (JID)**. |
| `-b <N\|N%>` | `--batch`, `batch=` | Ejecuta en oleadas controladas (ej. `--batch 2` o `--batch 25%`). |
| `--force` | `force=True` | Fuerza la operación (usado en `minion.upgrade` para reinstalar la misma versión). |
| `-o <fmt>` | `--out` | Formato de salida: `text` (default, streaming con colores), `json` (array JSON estructurado) o `ndjson` (una línea JSON por minion en vivo). |
| `--no-color` | env `NO_COLOR=1` | Desactiva colores ANSI (se apagan solos al redirigir a pipe; fuerza con `FORCE_COLOR=1`). |
| `--` | — | Separador literal: todo lo que sigue se pasa sin interpretar como flags de Pepper. |

### Comandos de administración del Master

```bash
pepper manage status              # Lista minions Up (conectados) y Down (aceptados pero desconectados)
pepper manage up                  # Solo minions conectados
pepper manage down                # Solo minions desconectados

pepper jobs list [limite]         # Historial de últimos jobs (default 20)
pepper jobs lookup <jid>          # Ver resultados completos de un job (--async o síncrono)
```

### Comandos de diagnóstico y ejecución remota

```bash
pepper '*' test.ping                                # Verifica conectividad mTLS
pepper '*' test.version                             # Muestra versión de cada minion
pepper '*' cmd.run "df -h /"                        # Ejecuta un comando de shell
pepper '*' cmd.run -- "ls -la --color=never /etc"   # Usa -- si el comando tiene flags propios
```

### Uso local con `pepper-call` (desde el propio Minion)

```bash
sudo pepper-call test.ping
sudo pepper-call grains.items
sudo pepper-call state.show_pps highstate
sudo pepper-call state.apply highstate --test
sudo pepper-call state.apply webserver queue=True
sudo pepper-call state.apply highstate --out json
```

---

## 7. Grains y Pillars

### Grains (Hechos del host — reportados por el Minion)

Al arrancar, cada minion recolecta automáticamente:
`id`, `hostname`, `kernel`, `arch`, `num_cpus`, `ipv4`, `os`, `os_family`, `osrelease`, `osfullname`, `pepper_version` — y los mezcla con `grains:` de `pepper-minion.yaml`.

```bash
pepper '*' grains.items                 # Ver todos los grains
pepper '*' grains.get osfullname        # Consultar un grain específico
pepper '*' grains.refresh               # Recargar pepper-minion.yaml y actualizar grains en el Master sin reconectar
```

En plantillas `.pps` y `file.managed` se acceden bajo `.grains`: `{{ .grains.os }}`, `{{ .grains.arch }}`, `{{ .grains.ipv4 }}`.

> **Frontera de seguridad:** Los *grains* sirven para targeting (`G@`) y plantillas, pero **nunca** se usan para seleccionar archivos de Pillar.

### Pillars (Variables y secretos — controlados 100% por el Master)

Se combinan por *deep-merge* en estricto orden de precedencia (el último gana):
1. `<pillar_roots>/common.yaml`
2. `<pillar_roots>/groups/<grupo>.yaml` (o `<grupo>.yaml`) por cada grupo asignado en el Master
3. `<pillar_roots>/minions/<minion_id>.yaml` (o `<minion_id>.yaml`)

```bash
pepper 'web-01' pillar.items            # Inspeccionar el Pillar compilado para web-01
pepper 'web-01' pillar.get db.host      # Leer una clave anidada (notación con puntos)
```

---

## 8. Estados (`.pps`, `top.pps` y Catálogo de Módulos)

### `top.pps` y Highstate

`<state_tree>/top.pps` mapea targets (`*`, `@grupo`, o `minion_id`) a listas de archivos `.pps`:

```yaml
'*':
  - base

'@webservers':
  - nginx
  - tls

'db-01':
  - postgres
```

```bash
pepper 'web-01' state.show_pps highstate       # Previsualizar plan compilado sin ejecutar
pepper 'web-01' state.apply highstate --test   # Dry-run con diffs a color
pepper 'web-01' state.apply highstate          # Aplicar highstate
pepper 'web-01' state.apply nginx              # Aplicar un estado específico (nginx.pps)
```

### Composición y dependencias entre estados

- **`include:`** (nivel raíz del `.pps`): importa otros `.pps` con deduplicación automática y detección de ciclos.
- **`require:`**: si alguno de los IDs o targets referenciados falló, este paso se omite automáticamente y marca error en cascada.
- **`onchanges:`**: solo ejecuta el paso (ej. `cmd.run` para `nginx -t`) si al menos uno de los **IDs de estado o rutas/targets** referenciados tuvo cambios reales.
- **`watch:`** (en `service.running`): dispara `systemctl reload-or-restart` si alguno de los **IDs de estado o rutas de archivo** observados cambió. *(Tanto `onchanges:` como `watch:` aceptan IDs de estado y rutas de archivo indistintamente).*

### Catálogo completo de módulos de estado

| Módulo | Argumentos principales | Notas clave |
| :--- | :--- | :--- |
| **`pkg.installed`** | `name` o `pkgs:` (lista YAML) | Soporta `apt`, `pacman`, `dnf`, `apk`. Idempotente. |
| **`pkg.removed`** | `name` o `pkgs:` | Desinstala paquetes si están presentes. |
| **`pkg.latest`** | `name` o `pkgs:` | Instala o actualiza a la última versión disponible. |
| **`file.managed`** | `name`, `content` o `source: pepper://...`, `template: true`, `mode`, `user`, `group`, `show_changes: false` | Escritura atómica, plantilla Go `text/template`, archivos binarios, diffs unificados a color, pre-check **SHA-256** (0 bytes si no cambió) y chunks de 256 KiB para archivos > 256 KiB. |
| **`file.directory`** | `name`, `mode`, `user`, `group`, `makedirs: "true"` | Crea directorio y asegura permisos/propietario. |
| **`file.absent`** | `name` | Elimina archivo, symlink o directorio recursivamente si existe. |
| **`file.symlink`** | `name`, `target`, `force: "true"` | Asegura enlace simbólico hacia `target`. |
| **`service.running`** | `name`, `watch:` (lista de rutas o IDs) | Verifica `active` + `enabled` en `systemd`; recarga si cambia algo en `watch:`. |
| **`service.dead`** | `name` | Detiene y deshabilita un servicio `systemd`. |
| **`user.present`** | `name`, `home`, `shell`, `uid`, `gid`, `groups:` (lista), `system: "true"`, `createhome: "true"` | Crea o ajusta usuario Unix. |
| **`user.absent`** | `name`, `purge: "true"` | Elimina usuario (y opcionalmente su home). |
| **`ssh_auth.present`** | `user`, `name` (llave pública SSH) | Añade llave en `~user/.ssh/authorized_keys` sin duplicar. |
| **`ssh_auth.absent`** | `user`, `name` | Elimina llave de `authorized_keys`. |
| **`cron.present`** | `user`, `name` (comando), `identifier`, `schedule` (o `minute`/`hour`/`daymonth`/`month`/`dayweek`) | Gestiona entradas en crontab marcadas con `# PEPPER_ID:` para idempotencia exacta. |
| **`cron.absent`** | `user`, `identifier` o `name` | Elimina la entrada del crontab. |
| **`cmd.run`** | `name` (o `command`), `cwd`, `creates`, `unless`, `onlyif` | Ejecuta shell con guardas de idempotencia; en `--test` reporta que correría sin ejecutar. |

### Ejemplo completo de `.pps`

```yaml
include:
  - base

install_nginx:
  pkg.installed:
    - pkgs:
        - nginx

nginx_conf_dir:
  file.directory:
    - name: /etc/nginx/conf.d
    - mode: "0755"

nginx_site_conf:
  file.managed:
    - name: /etc/nginx/conf.d/app.conf
    - source: pepper://files/app.conf.tmpl
    - template: "true"
    - mode: "0644"
    - require:
        - nginx_conf_dir

validate_nginx:
  cmd.run:
    - name: nginx -t
    - onchanges:
        - nginx_site_conf

ensure_nginx:
  service.running:
    - name: nginx
    - require:
        - install_nginx
        - validate_nginx
    - watch:
        - /etc/nginx/conf.d/app.conf
```

---

## 9. Auto-actualización de Minions (`minion.upgrade`)

Permite actualizar toda tu flota (incluyendo flotas mixtas **`arm64` + `amd64`** sin importar la arquitectura del Master) directamente desde el Master sobre mTLS 1.3.

### Paso 1: Coloca los binarios en el Master

```text
/var/lib/pepper/releases/1.5.0/
├── pepper-minion-linux-amd64
├── pepper-minion-linux-arm64
├── pepper-call-linux-amd64      # opcional (si existe, se actualiza junto con pepper-minion)
└── pepper-call-linux-arm64      # opcional
```

### Paso 2: Habilita el opt-in en los minions

En `/opt/pepper/pepper-minion.yaml`:

```yaml
allow_self_upgrade: true
```

*(Si endureces `pepper-minion.service` con `ProtectSystem=strict`, añade `ReadWritePaths=/usr/local/bin`).*

### Paso 3: Audita y despliega

```bash
# 1. Auditoría dry-run (no transfiere nada; valida allow_self_upgrade y permisos de escritura)
pepper '*' minion.upgrade --test

# 2. Despliegue gradual en oleadas del 10%
pepper '*' minion.upgrade --batch 10%

# 3. Forzar reinstalación de la misma versión en un host
pepper 'web-01' minion.upgrade --force
```

**Modo automático opcional:** en `pepper-master.yaml`, activa `auto_upgrade_minions: true` y `max_concurrent_upgrades: 5` para que cualquier minion que conecte con una versión distinta a la del Master se actualice solo (con cooldown de 10 minutos por host para evitar bucles si falla).

### Qué hace internamente cada actualización
1. Transfiere en bloques de **256 KiB** por mTLS 1.3 a un archivo temporal en el mismo directorio del binario.
2. Verifica el digest **SHA-256** completo.
3. Ejecuta `<temporal> --version` como **smoke-test** en la propia CPU del minion (si es de otra arquitectura o está corrupto, aborta y borra el temporal).
4. Escribe un centinela `<ruta>.upgrade-pending` y respalda el binario actual en `<ruta>.prev` (ej. `/usr/local/bin/pepper-minion.prev`).
5. Reemplaza atómicamente con `rename` (seguro en Linux aunque esté corriendo).
6. Responde al Master y reinicia limpio (`systemd` `Restart=always` o `syscall.Exec`).
7. **Rollback automático post-swap:** al arrancar, el binario nuevo inicia un *watchdog* de salud; si logra registrarse por mTLS 1.3 con el Master, elimina `.upgrade-pending`. Si no logra conectar en **60 segundos** (o crashea **3 arranques seguidos**), restaura `.prev` atómicamente y reinicia solo.

> **Modelo de confianza y decisión de diseño:** `minion.upgrade` hereda la frontera de confianza del Master (como cualquier orquestador central). Por eso `allow_self_upgrade` viene **desactivado (`false`) por defecto**: si prefieres binarios inmutables gestionados vía paquetes del SO y `ProtectSystem=strict`, nunca otorgas escritura sobre `/usr/local/bin`.

**Rollback manual en caso de emergencia (en el minion):**

```bash
sudo mv /usr/local/bin/pepper-minion.prev /usr/local/bin/pepper-minion
sudo systemctl restart pepper-minion
```

---

## 10. Escalabilidad, Caché, Logs y Métricas Prometheus

### Rendimiento a gran escala (500 – 3,000+ nodos)
- **Multiplexación full-duplex (`request_id`):** múltiples comandos (incluyendo heartbeats y jobs concurrentes) comparten el mismo túnel mTLS 1.3 sin bloquearse entre sí.
- **Backoff exponencial + jitter (`2s` → `60s`, `±30%`):** evita estampidas de handshakes TLS cuando reinicias el Master.
- **Caché en memoria con `mtime` y `SIGHUP`:** el Master cachea `.pps`, `groups.yaml`, `pillar` y archivos fuente automáticamente; puedes vaciarla manualmente en caliente:
  ```bash
  sudo kill -HUP $(pidof pepper-master)
  ```
- **Streaming NDJSON y Jobs por minion:** `pepper` imprime cada host apenas contesta, y cada resultado se guarda en `/var/cache/pepper/jobs/<jid>/<minion_id>.json`.
- **Descriptores de archivo:** `contrib/systemd/pepper-master.service` configura `LimitNOFILE=65536`.

### Métricas Prometheus (`/metrics`)

Configura `metrics_addr: "127.0.0.1:9105"` en `pepper-master.yaml` y consulta:

```bash
curl -s http://127.0.0.1:9105/metrics
```

Métricas clave expuestas:
- **Flota y PKI:** `pepper_master_info`, `pepper_connected_minions`, `pepper_accepted_minions`, `pepper_pending_csrs`, `pepper_certs_expiring_soon`
- **Conexiones:** `pepper_minion_connections_total`, `pepper_minion_disconnects_total`
- **Ejecución y latencia:** `pepper_active_jobs`, `pepper_commands_total`, `pepper_command_errors_total`, `pepper_command_duration_seconds_sum`, `pepper_command_duration_seconds_count`
- **Eficiencia y upgrades:** `pepper_file_hash_cache_hits_total`, `pepper_file_transfers_total`, `pepper_minion_upgrades_total`, `pepper_minion_upgrade_errors_total`
- **Runtime:** `pepper_cached_files`, `pepper_goroutines`, `pepper_mem_alloc_bytes`

### Logs

Tanto `pepper-master` como `pepper-minion` usan `log/slog` estructurado en `stdout` (compatible con `journalctl -u pepper-master -f` / `journalctl -u pepper-minion -f`) y opcionalmente en `log_file`.

---

## 11. Solución de problemas frecuentes (Troubleshooting)

| Síntoma | Causa más común | Solución |
| :--- | :--- | :--- |
| `x509: certificate is valid for ..., not <host>` | El `master_host` del minion no está en `cert_sans` del Master. | Agrega el hostname/IP a `cert_sans` en `pepper-master.yaml`, borra `server.crt` y `server.key` (NO borres `ca.crt`/`ca.key`) y reinicia `pepper-master`. |
| `master CA fingerprint mismatch` | `master_finger` en `pepper-minion.yaml` no coincide con el Master real (o posible MITM). | Verifica la huella real ejecutando `pepper key finger` en el Master (`master.ca`). |
| `pending CSR queue is full` (`429`) | Hay demasiados CSRs sin aprobar en `pending/`. | Aprueba o rechaza con `pepper key list` / `accept` / `reject`, o sube `max_pending_csrs` en `pepper-master.yaml`. |
| `Another state run is already in progress` | Ya hay un `state.apply` / `pepper-call` corriendo en ese minion. | Espera a que termine o agrega `--queue` (`queue=True`) para encolarlo automáticamente. |
| `Self-upgrade is disabled on this minion` | `allow_self_upgrade` está en `false` (default). | Agrega `allow_self_upgrade: true` en `pepper-minion.yaml` y reinicia `pepper-minion`. |
| `Target directory ... is not writable` en `minion.upgrade` | El servicio systemd tiene `ProtectSystem=strict` sin permiso de escritura sobre `/usr/local/bin`. | Añade `ReadWritePaths=/usr/local/bin` al unit file del minion y recarga systemd. |
| Minion aparece `Up` aunque se apagó sin cerrar TCP | Timeout largo de NAT/firewall. | Asegúrate de tener `heartbeat_seconds: 30` (default) en `pepper-master.yaml`. |
| `Could not connect to Pepper Master at /run/pepper/pepper.sock` | `pepper` no corre como `root` o el socket está en otra ruta. | Usa `sudo pepper ...` o exporta `PEPPER_SOCKET=/ruta/al/pepper.sock`. |
