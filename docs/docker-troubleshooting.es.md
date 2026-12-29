> 🌐 **Idioma:** [🇺🇸 English (Canonical)](docker-troubleshooting.md) · **Español (Espejo 1:1)**

# Solución de Problemas de Docker (Troubleshooting)

Este documento centraliza los fallos más comunes al operar con los *blueprints* de QA. Dado que nuestra arquitectura se basa en contenedores efímeros y volúmenes *bind*, la mayoría de los errores no provienen del código, sino de la interacción entre el demonio de Docker, la red interna y el sistema operativo anfitrión.

---

## 1. El Síndrome del Disco Lleno y las Redes Agotadas

**Síntoma:**
Al intentar ejecutar una prueba, recibes errores como `no space left on device` o `could not find an available, non-overlapping IPv4 address pool`.

**¿Por qué sucede?**
Docker sigue almacenando en caché de forma agresiva: imágenes colgantes (Dangling images), bases de datos temporales de Prometheus o Redes Bridge no destruidas. Además, los **volúmenes de caché persistentes** (`pnpm-store`, `uv-cache` y `composer-cache`) pueden crecer descontroladamente con el tiempo.

**La Solución:**
Ejecuta el saneamiento Nivel 1 (`./scripts/limpieza.sh` / `make clean` — preserva reportes humanos y volúmenes nombrados de caché para `QA_OFFLINE=1`), o destruye explícitamente los volúmenes nombrados (`down -v`) y cachés Nivel 3 sin requerir privilegios `sudo` en el host:

```bash
# Nivel 1 (por defecto): cachés técnicas y contenedores huérfanos (preserva volúmenes de caché y reportes)
./scripts/limpieza.sh
# Destruir explícitamente los volúmenes nombrados de caché (pnpm-store, uv-cache, composer-cache) en un stack:
make down-caches
# O ejecutar reseteo profundo Nivel 3 (sigue preservando imágenes Docker salvo --docker-prune --yes):
./scripts/limpieza.sh --deep
```

---

## 2. Permisos Denegados en Archivos Generados

**Síntoma:**
Linux te dice: `Permission denied` al intentar manipular reportes generados.

**¿Por qué sucede?**
Efecto secundario de los volúmenes *bind*. Cuando un contenedor efímero se ejecuta con `UID` `root` interno, crea los archivos y carpetas (como `prometheus_data/` o `reports/`) con propietario `0`.

**La Solución:**
Puedes utilizar el script maestro de saneamiento en 3 niveles `./scripts/limpieza.sh` (o la herramienta MCP `clean_workspace_11x`), que levanta un contenedor efímero Alpine (`--network none`) para purgar cachés técnicas Nivel 1 y reajustar permisos sin `sudo`, **preservando por defecto los logs y reportes legibles por humanos** (`playwright-report/`, `htmlcov/`, `reports/`, `*.log`, `.agents/artifacts/`) y **sin borrar imágenes Docker** salvo confirmación explícita `--docker-prune --yes`:

```bash
# Nivel 1 (por defecto): cachés técnicas, contenedores huérfanos y normalización UID (preserva reportes humanos e imágenes Docker)
./scripts/limpieza.sh
# Nivel 2: purga además logs y reportes humanos (preserva evidencia .agents/.cache/ e imágenes Docker)
./scripts/limpieza.sh --include-reports
# Nivel 3: purga profunda incluyendo estado/evidencia persistente (sigue preservando imágenes Docker, BREAKER-42 y graphify-out/)
./scripts/limpieza.sh --deep
# O mediante el alias del Makefile:
make clean
```

---

## 3. Conflicto de Puertos con Prometheus (9090)

**Síntoma:**
Error `Bind for 0.0.0.0:9090 failed: port is already allocated` al intentar lanzar el perfil de caos u observabilidad. *(Nota: El análisis AST con Graphify opera en modo CLI-first mediante `./scripts/actualizar-grafos-graphify.sh` sin demonios persistentes en el puerto 8080).*

**¿Por qué sucede?**
Ya tienes una instancia de Prometheus o un servicio Nginx corriendo en tu máquina *host* o en otro proyecto Docker que olvidaste apagar.

**La Solución:**
Mata el contenedor secuestrador y baja toda la red del compose:

```bash
docker ps | grep 9090
docker kill <id_del_contenedor_conflictivo>
docker compose -f docker-compose.qa.yml --profile chaos down
```

---

## 4. Salida Abrupta: "Exit Code 137" (OOM Killer)

**Síntoma:**
El contenedor muere arrojando `Exit Code 137`. Suele ocurrir con Playwright o Karate Labs (`sinfallas/karatelabs:2.1.4`), y especialmente al inyectar concurrencia masiva con Artillery, Locust o k6.

**¿Por qué sucede?**
El *OOM Killer* de Linux asesinó al proceso por consumir toda la memoria RAM.

**La Solución:**
Limitar la concurrencia (`--workers=1`) o asignar más RAM al entorno de Docker.

---

## 5. Errores de Permisos al Ejecutar Profilers Legados (`SYS_PTRACE`)

**Síntoma:**
Al utilizar profilers legados entre procesos como `py-spy` en Python o `clinic.js` en Node.js, el contenedor falla con mensajes de permisos denegados o errores de `ptrace(PTRACE_ATTACH)`.

**¿Por qué sucede?**
Por defecto, Docker aplica un perfil estricto de `seccomp` y `cap_drop: [ALL]` que impiden adjuntarse mediante `ptrace` a otro proceso.

**La Solución:**
Migra `qa-profile` a los **profilers in-process no-root de `v3.29+`** — `cProfile`/`pstats` y `memray` en Python/FastAPI y `node --cpu-prof --heap-prof` nativo de V8 en Node.js — que operan 100% sin root bajo `no-new-privileges:true` y `cap_drop: [ALL]` con cero `SYS_PTRACE` ni `seccomp:unconfined` (al igual que la cobertura Bash con `kcov` + `BATS` vía `BashEngine` `PS4`/`BASH_XTRACEFD`).

---

## 6. ZAP (DAST) falla al escribir el reporte HTML

**Síntoma:**
OWASP ZAP termina de auditar la API exitosamente, pero escupe un error de permisos `Permission Denied` al guardar el archivo `zap-report.html`.

**¿Por qué sucede?**
El contenedor de ZAP corre por defecto con el usuario no privilegiado `zap` interno, el cual no tiene permisos de escritura en el volumen *bind* mapeado desde tu máquina host.

**La Solución:**
Mantén el contenedor ejecutándose con su usuario no privilegiado (`UID 1000`, prohibido declarar `user: root` por cumplimiento Trivy `DS002` / DISA STIG) y asegura permisos de escritura previos en la carpeta mapeada o escribe el reporte en `/tmp/zap-report.html` extrayéndolo al cerrar. Al finalizar, ejecuta `./scripts/limpieza.sh` o `make clean` para normalizar permisos sin requerir `sudo`.

---

## 7. Un overlay de caos legado falla indicando "Cannot connect to the Docker daemon"

**Síntoma:**
Al ejecutar la prueba de resiliencia (`docker compose --profile chaos up`), un overlay legado (`gaiaadm/pumba`) muere inmediatamente con un error de conexión al demonio o viola la restricción Rule Zero contra `/var/run/docker.sock`.

**¿Por qué sucede?**
Los inyectores legados basados en el socket de Docker exigen montar `/var/run/docker.sock`, lo que falla en Docker rootless, Snap o runners CI no-root endurecidos.

**La Solución:**
Actualiza `docker-compose.chaos.yml.example` al **Socketless Chaos Proxy** no-root de `v3.29+` (`chaos-proxy` ejecutando `.agents/scripts/socketless_chaos_proxy.py` en `sinfallas/base-python-uv:3.15` con `--cap-drop=ALL`, `read_only: true` y cero `/var/run/docker.sock`; equivalente externo opcional: `Toxiproxy`), y apunta tus clientes de carga a `http://chaos-proxy:<puerto>`.

---

## 8. Errores de Dependencias o Compilación en Node.js/Vue/React (Zero-Trust)

**Síntoma:**
Al ejecutar `make qa-unit` o instalar dependencias, paquetes como `esbuild`, `prisma`, `cypress` o `bcrypt` fallan quejándose de que no pudieron ejecutar su script de post-instalación.

**¿Por qué sucede?**
Como medida de seguridad estricta, inyectamos un archivo `.npmrc` configurado con `ignore-scripts=true`. Esto bloquea los ataques de cadena de suministro, pero también detiene a las librerías legítimas que necesitan compilar binarios locales.

**La Solución:**
Identifica la librería que falló y declárala explícitamente en `pnpm-workspace.yaml` mediante un **mapa booleano `allowBuilds`** conforme a `SEC-09` (está prohibido declararlo en `package.json` vía `"pnpm"` / `pnpm.onlyBuiltDependencies`, que además es ignorado por `pnpm 12+` con `ERR_PNPM_IGNORED_BUILDS`, y nunca uses una lista YAML `- pkg` porque aborta con `ERR_PNPM_INVALID_SETTING`):
```yaml
allowBuilds:
  esbuild: true
  bcrypt: true
```
También puedes reconstruir los paquetes nativos confiables específicos dentro del contenedor efímero manteniendo intacto `ignore-scripts=true` en `.npmrc`.

---

## 9. Fallo en Pruebas de Integración por Base de Datos no Lista (PostgreSQL)

**Síntoma:**
Al ejecutar pruebas de integración o migraciones de Alembic, la consola arroja `psycopg2.OperationalError: could not connect to server: Connection refused` o `asyncpg.exceptions.CannotConnectNowError`.

**¿Por qué sucede?**
El contenedor `postgres` (`postgres:17-alpine`) se levanta en segundo plano (`up -d`), pero el motor PostgreSQL tarda entre 1 y 3 segundos en inicializar el clúster y aceptar conexiones TCP en el puerto 5432.

**La Solución:**
Asegura que tu script o comando espere la disponibilidad activa usando `pg_isready` antes de correr migraciones o suites:
```bash
docker compose -f docker-compose.qa.yml exec -T postgres sh -c 'until pg_isready -U "${POSTGRES_USER:-qa_user}"; do sleep 0.5; done'
```

---

## 10. Advertencias de Rendimiento, Memoria o ACL en KeyDB Multi-Hilo

**Síntoma:**
KeyDB emite advertencias como `WARNING: Memory fragmentation ratio is high`, fallos por memoria agotada (`OOM command not allowed`) o errores `WRONGPASS` / `NOAUTH` al conectar con el usuario por defecto bajo perfiles ACL endurecidos.

**¿Por qué sucede?**
KeyDB utiliza por defecto un modelo multi-hilo (`server-threads 4`). Ejecutar suites de estrés extremas con Locust/Artillery/k6 sin política de evicción (`maxmemory-policy`) puede saturar la memoria del contenedor. Además, los perfiles endurecidos QA 11X deshabilitan la cuenta legada sin autenticar vía ACL (`user default off`) y renderizan una credencial acotada con `envsubst` hacia un archivo ACL efímero en `tmpfs` (nunca embebido en Git ni en capas de imagen).

**La Solución:**
Verifica que el servicio `keydb` en `docker-compose.qa.yml` declare límites de memoria seguros y, cuando se active ACL, monte el archivo `tmpfs` renderizado (`user default off` + `user <svc> on >${KEYDB_PASSWORD} ~* +@all -@dangerous`) pasando `KEYDB_USER`/`KEYDB_PASSWORD` por entorno:
```yaml
    command: keydb-server --server-threads 2 --maxmemory 256mb --maxmemory-policy allkeys-lru --appendonly no --save "" --aclfile /run/keydb/users.acl
```

---

## 11. Bloqueo de Trivy por Permisos en Caché o Volumen Heredado

**Síntoma:**
Al ejecutar `./scripts/auditar-infra.sh` o `make audit`, Trivy arroja `permission denied` en `/root/.cache/trivy/db` o `mkdir /tmp/trivy-cache/db: permission denied`.

**¿Por qué sucede?**
Un contenedor Trivy sin privilegios (`-u "$(id -u):$(id -g)"`) no puede crear subdirectorios dentro de un montaje con propietario `root:root` (como un volumen nombrado recién inicializado por Docker o una carpeta residual de root).

**La Solución:**
Los scripts `./scripts/auditar-infra.sh` y `./scripts/generar-sbom-cyclonedx.sh` montan un directorio de caché en el host propiedad del usuario (`${XDG_CACHE_HOME:-${HOME}/.cache}/qa-11x-trivy`, configurable con `QA11X_TRIVY_CACHE_DIR` y respaldo automático en `${TMPDIR:-/tmp}/.qa11x_trivy_cache_<uid>`), evitando bloqueos de volúmenes nombrados en runners limpios de CI. Si la base en caché se corrompe o deseas limpiar un volumen heredado, purga sin `sudo`:
```bash
rm -rf "${HOME}/.cache/qa-11x-trivy"
docker volume rm -f qa11x_trivy_cache 2>/dev/null || true
./scripts/limpieza.sh
```

---

## 12. Fallos Silenciosos de Geometría Visual en JSDOM vs. Playwright

**Síntoma:**
Las pruebas unitarias de Vitest con `jsdom` pasan al 100%, pero en una sesión real Chromium con **Playwright** (`mcr.microsoft.com/playwright:v1.65.2-noble`), los botones de acción no pueden ser clickeados (`element is intercepted by other element`); ten en cuenta que `sinfallas/karatelabs:2.1.4` ejecuta contratos HTTP/API y HTML estático sin motor de navegador.

**¿Por qué sucede?**
JSDOM es un simulador lógico del árbol DOM, pero **NO computa CSS Layout, coordenadas ni z-index**. Elementos flotantes fijos (`position: fixed`) o footers desalineados cubren los botones en navegadores reales sin que JSDOM lo advierta.

**La Solución:**
1. Diseña todos los pies de página como elementos in-flow fuera de `<main>` dentro de un contenedor raíz en columna flex (preservando el landmark ARIA `contentinfo` de primer nivel):
```css
.app-shell {
  display: flex;
  flex-direction: column;
  min-height: 100vh;
}
main {
  flex: 1;
}
footer {
  margin-top: auto;
}
```
2. Valida siempre la geometría visual y la interactividad profunda en navegadores Chromium reales mediante `make qa-e2e` (**Playwright** `mcr.microsoft.com/playwright:v1.65.2-noble`; ten en cuenta que `sinfallas/karatelabs:2.1.4` valida contratos HTTP/API y HTML estático sin motor de navegador).

---

## 13. Fallo `ERR_PNPM_PACKAGE_MANAGER_CREATE_SLOT_DIR: Permission denied (os error 13)` en Contenedores Node/Frontend/Mobile (`UID 10001`)

**Síntoma:**
En GitHub Actions (`ubuntu-latest`, `uid=1001`) o en estaciones locales (`uid=1000` / `501`) sin `node_modules` previo, `pnpm install` aborta con `ERR_PNPM_PACKAGE_MANAGER_CREATE_SLOT_DIR` (`Failed to create virtual store slot directory at "/app/.../node_modules/.pnpm/...": Permission denied (os error 13)`) o `Failed to write cafs: Failed to create file at "/pnpm/store/v11/files/..."`.

**¿Por qué sucede?**
Las imágenes oficiales endurecidas `sinfallas/base-node-ionic:26` y `sinfallas/base-mobile-appium:26` ejecutan por defecto con `uid=10001(appuser)` y traen `/pnpm/store/v11/files/*` pre-poblados con propietario `10001:10001` (`0755`). Si `docker compose run` se invoca sin mapear el `UID:GID` del host, `uid=10001` no puede escribir en el checkout bind-mounted (`0755` del usuario `1001`/`1000`); y si solo se inyecta `-u "$(id -u):$(id -g)"` sin desbloquear `/pnpm`, el usuario `1001`/`1000` no puede escribir en `/pnpm/store/v11` (además, `pnpm` v12+ ignora variables heredadas `npm_config_*` y solo respeta `pnpm_config_store_dir`).

**La Solución:**
1. Declarar en `docker-compose.qa.yml` el micro-servicio `pnpm-store-init` (`chmod -R a+rwX /pnpm`) con `depends_on: condition: service_completed_successfully`, junto a `HOME: /tmp` y `pnpm_config_store_dir: /pnpm/store`.
2. Invocar siempre `docker compose run --rm -T -u "$(id -u):$(id -g)" <servicio> ...` en `Makefile` y pipelines CI (`QA-DOCKER-TTY-01`).
3. En herramientas CLI/Node.js que resuelvan el directorio de usuario cuando `process.env.HOME` está ausente (p. ej. en pruebas que hacen `delete process.env.HOME` bajo `UID 1001` en GitHub Actions u OpenShift, donde el `UID` no figura en `/etc/passwd` del contenedor), nunca invocar `os.homedir()` sin captura de excepción (`uv_os_homedir returned ENOENT`): envolver siempre `os.homedir()` en `try/catch` con fallback determinista a `os.tmpdir()` (`resolveSafeHomeDir`).

---

## 14. Fallos de `APPIUM_HOME`, `ADB_SERVER_SOCKET` y Drivers No-Root en `sinfallas/base-mobile-appium:26`

**Síntoma:**
Al ejecutar pruebas móviles con `sinfallas/base-mobile-appium:26`, Appium reporta ausencia de drivers (`No drivers installed`), WebdriverIO no encuentra módulos prehorneados (`Cannot find module 'webdriverio'`), o ADB no detecta el emulador del host (`adb devices` devuelve vacío).

**¿Por qué sucede?**
Bajo la Regla Cero y el endurecimiento no-root (`-u "$(id -u):$(id -g)"` con `HOME=/tmp`), Appium busca drivers en `$HOME/.appium` en lugar de usar el directorio prehorneado `/opt/appium-home` si no se preserva explícitamente `APPIUM_HOME`, y Node requiere `NODE_PATH=/opt/qa11x/node_modules`. Además, `sinfallas/base-mobile-appium:26` opera como Driver Bridge W3C sin emulador QEMU/KVM embebido (`ANDROID_HOME=/opt/android-sdk`), conectándose por TCP al servidor ADB del host o a una granja W3C remota.

**La Solución:**
1. Preservar las variables de entorno canónicas en `mobile-appium/docker-compose.qa.yml` (`HOME: /tmp`, `APPIUM_HOME: /opt/appium-home`, `ANDROID_HOME: /opt/android-sdk`, `ANDROID_SDK_ROOT: /opt/android-sdk`, `NODE_PATH: /opt/qa11x/node_modules`, `QA_MOBILE_ARTIFACT_DIR: /tmp/qa-11x-mobile-artifacts`).
2. Levantar el perfil del puente Appium (`--profile appium-live`) y auditar runtimes/drivers instalados (`uiautomator2`, `xcuitest`) antes de lanzar las suites E2E:
```bash
# Auditar OpenJDK 21, Android ADB, Appium 3 y drivers prehorneados bajo APPIUM_HOME=/opt/appium-home:
make qa-drivers

# Levantar el puente W3C Appium apuntando al ADB del host vía ADB_SERVER_SOCKET=tcp:host.docker.internal:5037:
make qa-bridge
```

---

## 15. Apagados Térmicos, Saturación de RAM y Tormentas `veth*` en `NetworkManager` / `tailscaled` (`QA-DOCKER-LOOP-01`)

**Síntoma:**
La CPU sube al 100 %, la RAM alcanza 95–100 %, `NetworkManager` registra miles de eventos `new Veth device`, `tailscaled` repite `LinkChange: major, rebinding` o el kernel Linux dispara `HARDWARE PROTECTION shutdown (Temperature too high)`.

**¿Por qué sucede?**
1. Múltiples subagentes IA en paralelo (p. ej. `/teamwork` o varias ventanas del IDE) lanzan `docker run` ad-hoc de QA (`pytest`, `mutmut`, `vitest`) al mismo tiempo sin límites (`--cpus`, `--memory`, `--pids-limit`) ni `--network none`.
2. Contenedores con `restart: always` / `unless-stopped` entrando en CrashLoop infinito, o procesos `make`/`docker run` cancelados que dejan contenedores vivos en `dockerd`.

**La Solución:**
1. Canalizar toda ejecución Docker QA por `run_ephemeral_qa` (aplica cola FIFO `QA_MAX_CONCURRENT_CONTAINERS=1`, guardrails pasivos Linux de temperatura `< 85 °C` y RAM disponible `>= 12 %`, auto-remediación de CrashLoops del workspace y teardown garantizado tras timeout/abort).
2. Ejecutar `qa-11x doctor` para detectar contenedores en `restarting`, redes `br-*` huérfanas, temperatura/RAM y estado de `NetworkManager`.
3. En hosts Linux con `NetworkManager` + `tailscaled`, configurar una sola vez el descarte de interfaces virtuales de Docker:
```ini
# /etc/NetworkManager/conf.d/99-unmanaged-docker.conf
[keyfile]
unmanaged-devices=interface-name:veth*;interface-name:docker0;interface-name:br-*
```
4. Prohibir fan-out paralelo de `docker run` en subagentes y exigir `restart: "no"`, `cpus`, `mem_limit`, `pids_limit` y `network_mode: none` / `--network none` en tareas offline (`QA-DOCKER-LOOP-01`).
