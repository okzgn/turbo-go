# Cambios de Turbo

[English](CHANGELOG.md)

- **Para actualizar:** haga una copia de la carpeta de sitios, incluido `turbo.config`, y lea "Al actualizar" de cada versión posterior a la suya, de la más antigua a la más nueva. Después pare Turbo, sustituya el binario, arránquelo y lea su log. `dx-lua`, si lo usa, se compila y se sustituye aparte.
- **Para volver atrás:** ponga de nuevo el binario anterior. "Al actualizar" de v2.4, y de cada versión desde v2.5, dice qué más hace falta.
- **`turbo.config`** tiene el mismo formato desde v2.4. Uno anterior se convierte, y el primer guardado desde el panel conserva el original como `turbo.config.v1.bak`, que hace falta para volver a v2.3.
- **Binarios:** v2.5.2 fue la primera versión publicada con binarios después de v2.3.rc3; las intermedias son commits de `main`, y v2.5.4 y v2.5.5 son etiquetas sin binarios. Los publicados son estáticos y se compilan con el último parche de Go 1.27: compruebe la descarga con `SHA256SUMS` ([SECURITY.md](SECURITY.md#checking-a-download)).

## v2.8.0

- **Certificados automáticos:** Turbo pide a Let's Encrypt los certificados HTTPS de los sitios y del panel, y los renueva, sin Certbot. Los subdominios y los alias comparten el de su dominio. Actívelo en **Certificates**, para todos los sitios o solo para los que elija ([README](README.es.md#certificados)).
- **Certbot** sigue funcionando igual, en los sitios que deje en el modo manual y para los comodines.
- **Un panel nuevo:** el menú al lado, cada sitio con sus ajustes en pestañas, una dirección para cada página, todas las preguntas de un cambio en un solo formulario, y los límites cambiados a la vez. Sigue el tema claro u oscuro del sistema, y funciona en un teléfono. La API no ha cambiado.
- **El panel está hecho de módulos** de JavaScript y CSS, sin nada que instalar ni compilar ([cómo está hecho](server/PANEL.md), en inglés).
- **`TURBO_ACME_CA`** pone otra autoridad, como la de pruebas de Let's Encrypt.

### Al actualizar

- No cambia nada hasta que acepte las condiciones de Let's Encrypt en **Certificates**, o diga ahí que lo sigue haciendo a mano: mientras tanto, el panel muestra un aviso. Después use "Save configuration".
- Los certificados en uso se quedan hasta que les toca renovarse. Los sitios con un adaptador DNS siguen con Certbot.
- **Una copia de `turbo.dev` en el directorio de sitios** se sigue sirviendo, en lugar del panel nuevo. Apártela, y haga otra vez sus cambios sobre los archivos nuevos: `admin/m.css` ya no se usa.
- **Para compilarlo,** Go descarga ahora los módulos de `go.mod`: `acmez`, y tres de `golang.org/x`.
- **Para volver a v2.7.0,** que no conoce los certificados automáticos, pida antes uno con Certbot en los sitios que solo tienen uno automático (**HTTPS**: "Switch to manual", y "Create"), y en el panel si tiene un host propio (lo mismo, en **Certificates**): sin él, pierden su HTTPS. v2.7.0 ignora los ajustes nuevos de `turbo.config`, lo dice en el registro, y los quita cuando guarda.

## v2.7.0

Dos cambios grandes. No hubo v2.6: lo que iba a llevar está aquí.

- **Un usuario para cada sitio:** en Linux y Windows, los scripts de cada sitio se ejecutan con un usuario del sistema propio, que crea Turbo: no pueden leer otros sitios, `turbo.config` ni las claves de los certificados. Para eso, Turbo arranca como root o como administrador. Si no, **los scripts no se ejecutan**, salvo que usted lo permita.
- **Proxies inversos:** a cualquier ruta de un sitio puede responder otro servidor o un puerto interno, que el visitante no ve.

### Al actualizar

**En Linux, con la unidad de referencia**

- Copie la carpeta de sitios, y sustituya el binario **y la unidad** ([`deploy/turbo.service`](deploy/turbo.service)): `sudo cp turbo.service /etc/systemd/system/ && sudo systemctl daemon-reload && sudo systemctl restart turbo`. Pase a la nueva lo que hubiera cambiado en la anterior, o déjelo en un añadido (`systemctl edit turbo`). Con la unidad anterior, o con un `User=` suyo, los sitios se sirven, pero sus scripts responden 500.
- Los permisos cambian en el primer arranque: `/home/server` y la carpeta de cada sitio pasan a `0711`, y cada `@`, a `0750` con el grupo del usuario de su sitio. Lo que guarde junto a los sitios (una copia, una clave) podrían leerlo otros usuarios de la máquina si sus propios permisos lo dejan: el log lo dice. Las claves privadas y `turbo.config` se vuelven a cerrar cada 30 segundos, también las que usted ponga a mano.
- Quien edite los sitios por estar en el grupo `turbo` ya no puede entrar en cada `@`. Copie los archivos como root y devuélvalos con `sudo chown -R turbo:turbo /home/server`: Turbo pone lo demás.

**En Linux, arrancado de otra forma**

- Ponga el binario donde solo root pueda cambiarlo (`/usr/local/bin`) y arránquelo con `sudo` desde la carpeta de sitios. Turbo responde a las peticiones con el usuario dueño de esa carpeta; si es root, con uno nuevo, `turbo`. Para seguir sin root, `TURBO_SCRIPTS_WITHOUT_ISOLATION=1` ejecuta los scripts como hasta ahora.

**En Windows**

- Sustituya el programa y arránquelo desde una consola abierta con "Ejecutar como administrador", en la carpeta de sitios o con `TURBO_DIR`; o [como servicio](README.es.md#como-servicio-de-windows), sin WinSW ni NSSM. Para seguir sin ser administrador, ponga `TURBO_SCRIPTS_WITHOUT_ISOLATION=1`.
- Tenga el programa donde solo los administradores puedan cambiarlo, como `C:\Program Files\Turbo`: se ejecuta como administrador, y el log avisa si otro puede poner uno distinto en su lugar.
- Si Turbo no acepta su carpeta de sitios, escribe la orden que se lo permite (`icacls … /grant …`). Nunca acepta la raíz del disco de Windows, `C:\Program Files`, `C:\ProgramData`, la carpeta entera de un usuario ni una carpeta de la red: en una de estas, los sitios no tienen usuarios.
- El programa de un preprocesador tiene que estar en un disco de la máquina: el usuario de un sitio no tiene acceso a las carpetas de la red.
- La primera vez, mire si el firewall deja entrar a los visitantes: es otra cuenta la que abre los puertos.
- Con certificados de Certbot: como administrador, Turbo no lo ejecuta mientras usuarios que no son administradores puedan cambiar `C:\Certbot`, donde lee su `cli.ini`. Si esa carpeta ya estaba, el certificado dice cómo cerrarla.
- La `@` de un sitio cuyos scripts pueden escribir en toda ella recibe un archivo vacío `turbo.keep`, que no pueden borrar.

**En macOS**

- Allí los sitios no tienen usuarios: arranque Turbo sin `sudo`, con `TURBO_SCRIPTS_WITHOUT_ISOLATION=1` si tiene scripts. Como root ya no ejecuta ninguno.

**Scripts, en Linux y Windows**

- **Dónde pueden escribir:** los sitios que ya tenían preprocesadores siguen escribiendo en toda la `@`. En uno nuevo, solo en las carpetas de **Writable folders** (`cfgD`). Cuando sepa cuáles necesita un sitio antiguo, elíjalas ahí: es lo que impide que un script cambie las demás.
- **PHP:** en `php.ini`, `session.save_path = "${TMPDIR}"` (`"${TEMP}"` en Windows). Las sesiones abiertas se pierden: PHP no acepta las de otro usuario.
- **Programas en una carpeta cerrada** (`php-cgi`, `dx-lua`): cualquier usuario tiene que poder pasar por ella. El log dice cuál no lo permite, con la orden que lo arregla.
- **Lo que contaba con el usuario de Turbo** deja de funcionar: carpetas de fuera de los sitios en las que escribía un script, tareas de cron, o una base de datos que deja entrar sin contraseña a un usuario del sistema. El nuevo está en **User**, en cada sitio, y puede darle otro nombre.
- **Los archivos que un script crea con `0600`**, en Linux, no se sirven: Turbo no puede leerlos. Responden 503, y el log lo dice.
- Un script ya no inicia sesión en el panel con la contraseña por defecto.

**API y `turbo.config`**

- `turbo.config` gana `D` en el `!` de cada sitio. En las consultas, `!` lleva también `D`, `U`, `UI` y `UK`, y `.`, `ISO` y `DEF` ([API](API_SPECIFICATION.es.md#85-detalle-operativo-el-usuario-de-cada-sitio-cfgu-cfgk-cfgd)).
- `.` tiene dos ajustes más, `BT` y `BR`, los de los proxies.
- `addRewrite` acepta `proxy>http://…`, y `proxy>=…` con una expresión. Están en la misma lista, `=`: un cliente que la lee puede encontrarlos ([API](API_SPECIFICATION.es.md#proxies)).
- Añadir o borrar una reescritura en el endpoint de un proxy, o dentro de él, pide la contraseña actual. `delRewrite` la recibe en `b`.
- Turbo deja los desafíos de Certbot en `turbo.certificates/.webroot`, y ya no en la `@` del sitio. En Windows como administrador, la carpeta de Certbot es `C:\ProgramData\Turbo\certificates`, y crea otra cuenta de Let's Encrypt.
- Los workers dx solo los comparten los sitios con el mismo usuario: puede haber más. Los que están sin uso tienen un límite común, `CGP`.

**Para volver a v2.5.6**

- Ponga de nuevo el binario y, en Linux, la unidad y los permisos: `sudo systemctl stop turbo`, `sudo chown -R turbo:turbo /home/server && sudo chmod 0750 /home/server` y `sudo install -d -o root -g root -m 0755 /home/server/turbo.dev`. En Windows, borre antes el servicio, si lo creó: v2.5.6 no sabe serlo. La carpeta de sitios conserva los permisos de la v2.7.0: el usuario que la arrancó puede seguir con ella, y a otra cuenta con la que se ejecutara la v2.5.6 hay que volver a dársela (`icacls … /grant …`).
- `turbo.config` vale tal cual, pero v2.5.6 descarta los proxies, `BT`, `BR` y las carpetas en las que se puede escribir, con un aviso en el log, y los pierde cuando lo guarda: conserve una copia. A las rutas que tomaba un proxy responden los archivos del sitio. Sin la copia, al volver a la v2.7.0 no habrá proxies, y los scripts podrán escribir otra vez en toda la `@` de cada sitio con preprocesadores.
- Las cuentas `tb-…` pueden quedarse, porque nada se ejecuta con ellas. Antes de volver, vacíe las contraseñas que puso en **User password**: la cuenta que tiene una la conserva.

### Novedades

- Panel: **User**, **User password** y **Writable folders**, en cada sitio y subdominio (`cfgU`, `cfgK`, `cfgD`). Un subdominio usa el usuario de su sitio hasta que se le da uno.
- Panel: un aviso fijo arriba mientras los sitios no tengan usuarios propios, y otro mientras la contraseña sea la de fábrica.
- En Linux como root, y en Windows como administrador, Turbo son dos procesos: uno pequeño con privilegios, que no lee lo que llega de la red, y el que responde a las peticiones, sin ellos.
- En Windows, Turbo puede ser un servicio por sí mismo, con sus mensajes en el Visor de eventos.
- Borrar un sitio termina todo lo que sus scripts tuvieran en marcha, también lo que se había separado de ellos (`setsid`).
- Panel: **Add proxy**, en cada sitio y subdominio, con una dirección o una expresión (`addRewrite`). Cierre a la red el puerto de cada backend, o haga que solo escuche en `127.0.0.1`.
- Lo que pasa por un proxy se envía según llega, sin esperar al resto, con WebSockets y eventos (`text/event-stream`).
- El backend recibe el `Host` que pidió el visitante si está escrito por su IP, `localhost` o un nombre sin puntos, y el suyo si es un dominio.
- Panel: **Silence of a proxy** (`BT`, un minuto) y **Concurrent requests to a backend** (`BR`, 1024, de las que un cliente puede ocupar una cuarta parte).
- Un proxy que lleva de vuelta a Turbo responde 508 en lugar de dar vueltas.

### Correcciones

- HTTP/1: una respuesta dada antes de leer el cuerpo entero (un 404, un 413) le llega a un cliente que pidió cerrar la conexión. En Windows podía perderse.
- En Windows, la primera visita tras un arranque ya no espera a que se lean los tipos MIME del registro.
- Panel: un error que llega justo después de un mensaje largo de éxito ya no sale en verde.

### En el repositorio

- Los proxies están en `server/a.turbo.main.proxy.go`, salvo lo que comparten con las reescrituras. No añaden dependencias.
- `customNetHttp` tiene tres parches más ([PATCHES.md](customNetHttp/PATCHES.md)): P17, para que otro proceso pueda ejecutar un CGI; P18, el de la corrección de HTTP/1; y P19: lo que un backend envía sin que se le pida no va al log.
- Las pruebas de los usuarios de los sitios necesitan root o un administrador ([TESTING.md](TESTING.md#running-the-tests)), y la integración continua las ejecuta.
- `turbo_windows_amd64.syso` y `turbo_windows_arm64.syso` son el manifiesto que `go build` pone en el programa. Los crea `internal/windowsmanifest`.

## v2.5.6

Corrige lo que encontró una revisión de v2.5.5; entre ello, que nada decía que un certificado no se estaba renovando hasta que caducaba.

### Al actualizar

**Pasos**

- Turbo ya no arranca con una clave repetida en `turbo.config` (dos bloques del mismo sitio, dos `"PA"`), de la que usaba la última. Si el suyo puede haberse editado a mano, cópielo y guarde la configuración desde el panel antes de actualizar: cada clave se escribe una vez, con lo que está en uso.
- Sustituya el binario, y compile `dx-lua` 0.3.4 si lo usa. `turbo.config` no cambia, y volver a v2.5.5 no necesita nada.
- Lea el log tras el arranque: puede decir por primera vez que un certificado no se está renovando (con systemd, `journalctl -u turbo | grep -iE 'level=(WARN|ERROR).*certificate'`).
- Si ha gestionado varios sitios con una conexión lenta, compruebe que ninguno tiene lo que era para otro: el panel podía aplicar una acción al sitio abierto entretanto.
- Si una caché delante de Turbo ha guardado un 412 o un 416 en el lugar de un archivo, vacíela: esos errores salían con el `Cache-Control` del sitio.

**Configuración**

- Un `M` que es solo `{TURBO_CURRENT_DIR}` o `.` es el directorio de su propio `turbo.config`, se arranque Turbo desde donde se arranque; un `WARN` lo dice hasta que se guarda la configuración. Si el suyo cuenta con el directorio de trabajo, escriba su ruta. En un archivo que no tiene nada más, sigue siendo el directorio de trabajo.
- `setM` acepta una copia de la carpeta de sitios cuyo `M` es ese (respondía 400), y nombra el directorio en uso cuando no es el pedido.
- Una recarga quita también la respuesta `0` que el archivo ya no tiene (vuelve su texto de fábrica), y los subdominios de un dominio sin `@` propia que se quitó de él. Seguían hasta que Turbo se paraba. Un sitio con `@` que se quita del archivo se sigue sirviendo, con los ajustes por defecto: saque también su carpeta.
- Un `WARN` dice cuándo el usuario o la contraseña del panel en uso no están en `turbo.config`: el siguiente arranque tendría los de fábrica. Guarde la configuración para escribirlos.

**Hosts**

- Un host va al nombre más cercano que lo cubre, sea de un sitio o de un subdominio. Los subdominios escritos en `example.com` por los que respondía `*.example.com` o `dev.example.com`, o que daban 404, se sirven de nuevo. Si tiene ambos y quiere que responda el sitio, borre el subdominio (`delSite`, con su carpeta). Un `WARN` al arrancar dice si un sitio sirve ahora un host de `PA`.
- `addSubdomain` acepta un subdominio que otro sitio cubre. Respondía 400 `"Matches site: …"`.
- En Windows y macOS, la carpeta nueva de un subdominio se sirve también dentro de la de un sitio escrita con mayúsculas (`Example.com/new/@`).

**Archivos y despliegues**

- Lo que un sitio tiene y no se puede leer responde 503 con `Retry-After: 2`, y no 404 ni un 200 cortado, y un `ERROR` nombra el archivo. También un sitio cuya `@` se borró, hasta que Turbo lo desactiva (como mucho 30 s); entonces, 404.
- En Linux y macOS, el usuario de Turbo tiene que poder leer las carpetas de un sitio, no solo entrar en ellas (`0755`, o `0750` con su grupo): con `0711` sus páginas respondían 404, y ahora 503. Un archivo oculto con sus permisos deja ver ahora que existe: sáquelo de `@`.
- `delSite` dice por qué no pudo borrar un sitio, tras `"Error deleting"`. Mientras un sitio se borra, él y sus subdominios responden 503.
- `delSite` responde 400 si otro sitio pasaría a servir el host del panel, y también `cfgR` al desactivar la redirección de `www.<sitio>`. Dele antes otro host al panel (`PA`).
- Mientras el disco de los sitios no está, `delSite`, `addSite`, `addSubdomain`, `setC`, y `cfgC` y `cfgPC` con `a="1"`, responden 400 y no hacen nada; lo que hacían se perdía cuando volvía. Si pone un directorio de sitios nuevo y vacío en el lugar del que está en uso, deje en él la carpeta de un sitio.
- `hardUpload` responde 500, y no 400, cuando no puede dejar `@` como estaba, y nombra la carpeta que tiene los archivos (`@.previous-…`). Si el log avisa de una de esas carpetas, compruebe que al sitio no le falta nada de ella antes de borrarla.
- En Windows, `hardUpload` y `delSite` esperan hasta unos 10 s a los archivos que están abiertos. Dé más tiempo que ese a sus clientes de la API: si se van, no se hace nada.
- De dos archivos de una subida con el mismo nombre se queda el primero, y el otro se enumera como descartado; se quedaba el último. Un cliente que envía dos veces un archivo para sustituirlo tiene que enviar solo el último.

**Reescrituras**

- Una reescritura se aplica a toda ruta que abre su carpeta o su archivo, también con otro nombre que el disco toma por el mismo. Si un enlace (simbólico o duro) solo se diferencia de aquello a lo que lleva en las mayúsculas, los acentos o los caracteres invisibles, las reescrituras de uno se aplican a ambos, y una redirección entre ellos no acabaría nunca: borre el enlace.
- Si una reescritura cierra una carpeta en APFS, HFS+, una carpeta de Linux con `casefold`, un ZFS con `normalization` o un volumen de Windows montado en Linux, mire en `turbo.visits` cómo se ha pedido: se podía obtener con otro de sus nombres.
- Una redirección con una `?` justo detrás de su dominio va a ese dominio, sin la ruta ni la consulta pedidas, también cuando no hay nada detrás de la `?`. Para añadirlas, escriba el dominio solo. Si la suya va a un servidor que no es suyo, ese servidor puede haber recibido esos parámetros.
- A través de un alias de un comodín, `{SITE}` da el alias, y también `{DOMAIN}` en un sitio comodín. `{WILDCARD_SITE}` y `{WILDCARD_DOMAIN}` siguen dando el comodín. `cfgR` y `cfgW` ya no redirigen un alias de un sitio comodín.
- A través de una reescritura cuyo destino tiene consulta, un script recibe como mucho 1000 parámetros, contando los del destino, y ninguno que PHP tome por uno del destino con otra grafía (`user.role` por `user_role`, `role[]` por `role`). Lo que venía tras el `;` de uno que se quita conserva un `;` delante.

**Scripts**

- Las cabeceras de un script que sigue en marcha salen 100 ms después de que las escriba; por HTTP/1.1 su respuesta va entonces en trozos, sin `Content-Length` salvo que lo dé el script. Las redirecciones y las respuestas sin cuerpo siguen esperando a que el script termine.
- Un CGI que responde 204 o 304 sigue hasta su final, escriba lo que escriba tras sus cabeceras, y su respuesta sale entonces.
- Un `WARN`, como mucho una vez por minuto para cada script, nombra aquel cuya respuesta no mide lo que dice su `Content-Length`.

**Límites**

- El límite de cada IP es de `CII` peticiones por `CIS` con cualquier `CIL`. Con un `CIL` menor que `CIS`, o que no es múltiplo suyo, pasaban hasta 50 veces más: compruebe que `CII` basta para sus visitantes. Con los valores por defecto no cambia nada.
- `setMBB` rechaza menos de 1024 bytes, y `setMHB` menos de lo que ocupan las cabeceras de esa misma petición más 1024 (400). Un `turbo.config` que tiene menos se sigue cargando.
- `MHB` debería superar a `MUB` en al menos 2048 bytes: `setMUB`, `setMHB` y un `WARN` para `turbo.config` dicen cuánto basta. Por HTTP/2, una dirección que cabe en `MUB` y no en `MHB` recibe 431, y no un error de protocolo.
- Por HTTP/1.1, una petición mal formada recibe siempre su propio error (400, o 501 por un `Transfer-Encoding` desconocido), nunca un 431.

**Certificados**

- Líneas nuevas en el log, al arrancar y una vez al día. `WARN`: una renovación que falló (con `expires`, `daysLeft` y `reason`), un certificado que no se puede leer, y uno que Turbo no está renovando y caduca en 14 días, o en un cuarto de su vida si es menos. `ERROR`: uno en uso que ha caducado.
- `cfgC` con `a="1"` ("Create SSL") responde antes, una vez, el error de una renovación que falló (400). Solo responde `"SSL certificate active"` para un certificado que se puede cargar y al que no le toca renovarse, y emite otro en cualquier otro caso; se guiaba por la fecha de los archivos.
- El panel ofrece "Create SSL", y no "Delete SSL", para un certificado al que le toca renovarse, también para uno puesto a mano, que Turbo no renueva. `C` de `subdomains` y de `subdomainData` es entonces `0`, y `PCC` es `false`.
- Los certificados que duran menos de 90 días se renuevan cuando les queda un tercio de su vida, o la mitad si duran menos de diez días.
- `"Certbot is not installed"` significa solo que no hay ninguno en el `PATH`; los demás errores de Certbot dicen su causa.
- Lo que Certbot ha lanzado (un hook, por ejemplo) termina con él cuando Turbo se para o a un intento se le acaba el tiempo.

### Correcciones

**Sitios y archivos**

- El 412, y el 416 de un rango, van sin las cabeceras del sitio sobre cómo guardar o decodificar un cuerpo: una caché podía guardarlos en el lugar del archivo.
- Cuando el primer índice de una carpeta no se puede leer, ya no se sirve el siguiente en su lugar.

**Panel**

- Por HTTP/2, `WT` ya no corta una subida larga: `RT` limita el cuerpo, y `WT` lo que viene después.
- Una acción tiene `WT` para su respuesta desde que empieza: el panel decía "Network error" tras una larga que sí había hecho.
- Una subida que tarda más que `RT`, o que pasa de `MBB`, dice qué límite fue.
- Una subida ya no deja un sitio sin sus archivos cuando un script vuelve a crear `@` entretanto.
- "Site deleted" dice si no se pudieron borrar algunos archivos, y en qué carpeta están.
- Un login o una acción en curso cuando cambian las credenciales, o cuando se cierran todas las sesiones, ya no se aplica con las anteriores.
- `delMIME`, `delHeader`, `delPreprocessor` y `delIndex` responden `… not found`, como dice la API, también en un sitio que no tiene ninguno; antes era `No MIMEs defined` y similares.

**Configuración**

- Un `turbo.config` que no se pudo leer se vuelve a intentar cada 30 s. Uno que desaparece justo al leerlo ya no se toma por una instalación nueva, con los ajustes y las credenciales por defecto.

**Scripts y workers dx**

- `QUERY()` y `COOKIE()` dan `''` también cuando el nombre se repite tras los 1000 primeros con otro valor (para `COOKIE()`, como array).
- Una respuesta más larga que su `Content-Length` llega hasta lo que declara; podía llegar vacía, o cerrar una conexión HTTP/2.
- Una respuesta o un cuerpo de petición cuyo archivo temporal no se puede releer ya no se da por completo: el cliente ve el corte, o recibe un 500.
- Con la carpeta temporal llena, las respuestas de un cliente solo se cortan cuando otra petición necesita su plaza, y el log dice por qué.
- En Windows, cuando Turbo termina un script, un worker o Certbot, termina también todo lo que ha lanzado.
- `dx-lua` 0.3.4 y `dx-core`: leer un formulario no ocupa más memoria que su cuerpo.

**Límites**

- `Retry-After` dice cuánto hay que esperar de verdad, también en los logins de una red IPv6.

**Certificados**

- Turbo comprueba que puede escribir en la carpeta de un sitio antes de pedir su certificado, que emitía y tiraba cada día.
- El panel conserva su certificado en uso cuando sus archivos no se pueden mirar; solo deja de usarlo si los archivos no están.
- "Delete SSL" borra los dos archivos o ninguno, y una instalación cortada a medias (un corte de luz) se termina en el siguiente arranque.
- Un certificado no se renueva si el e-mail de su sitio, o `PCE`, se quitó mientras esperaba su turno.

### En el repositorio

- `dx-lua` se compila con mlua 0.12.3, y el parche P16 de `customNetHttp` termina un CGI cuyo cuerpo no se puede leer entero.
- Las pruebas de macOS están en un workflow propio (`macos.yml`), que `macos-again.yml` vuelve a lanzar cuando GitHub no tiene máquina para él. Cada ejecución dice qué falló en sus anotaciones.
- `deploy/real-ports-test.sh` y `deploy/systemd-test.sh` dicen cómo ejecutarlos donde los puertos 80 y 443 están en uso.
- Los documentos y los comentarios del código dicen lo mismo con muchas menos palabras, y se ha quitado código sin uso. Las pruebas, las comprobaciones y la publicación se explican ahora en [TESTING.md](TESTING.md), no en el README.

## v2.5.5

v2.5.4 con el servidor HTTP de Go 1.27.5, cuyo HTTP/2 está escrito de nuevo.

### Al actualizar

- Sustituya solo el binario: `turbo.config`, la API y `dx-lua` no cambian, y volver a v2.5.4 no necesita nada.
- Una petición con más de 500 campos de cabecera recibe 431, también si caben en `MHB`.
- HTTP/2 envía antes lo que el cliente dice que es más urgente.
- HTTP/2 rechaza una petición con dos `Content-Length` distintos, o con uno que no es 0 y sin cuerpo. Una que llega por HTTPS y dice `:scheme: http` cuenta como HTTPS, también para los scripts.
- macOS 13 (Ventura) o posterior. Compilar desde el código necesita Go 1.27.5.

### En el repositorio

- `customNetHttp` se regenera desde Go 1.27.5, con sus 15 parches rehechos. `regenerate` fusiona también `net/http/internal/http2` y `net/http/internal/httpsfv`.

## v2.5.4

v2.5.3 con las correcciones de seguridad de Go 1.26.12. **Actualice cuanto antes.**

### Al actualizar

- Sustituya solo el binario: `turbo.config` y `dx-lua` no cambian, y volver a v2.5.3 no necesita nada.
- `hardUpload` ya no toma un campo cuyo nombre va en `name*=`, ni un nombre de archivo partido en trozos (`filename*0=`, `filename*1=`). Lo que envían los navegadores (`name=`, `filename=`) y `filename*=UTF-8''…` siguen igual.
- Compilar desde el código necesita Go 1.26.12.

### Correcciones

- Leer un formulario del panel, incluido el del login, ya no ocupa muchas veces su tamaño en memoria (GO-2026-7037, CVE-2026-97048; GO-2026-7039, CVE-2026-97049).
- Las demás correcciones de Go (GO-2026-7049, GO-2026-7051 y GO-2026-7052) están en código que Turbo no usa.

### En el repositorio

- `regenerate` fusiona también `internal/mediatype`. `govulncheck` no ve los paquetes de Go copiados en `customNetHttp`: una v2.5.3 compilada con Go 1.26.12 sigue sin estas correcciones.

## v2.5.3

Corrige lo que encontró una revisión externa de v2.5.2.

### Al actualizar

- Sustituya el binario, y compile `dx-lua` 0.3.3 si lo usa.
- **Volver a v2.5.2:** borre antes los sitios con un nombre que solo acepta v2.5.3 (una etiqueta única o última de 32 a 63 bytes, o etiquetas por encima del tercer nivel de más de 63 bytes entre todas), o v2.5.2 no arrancará. Y un dominio sin su `@` se conserva allí con sus subdominios, sin servirse, hasta que vuelva su `@`.
- **Sitios sin su `@`:** mientras solo falta la `@` de un sitio, sus subdominios se siguen sirviendo, y el propio nombre del sitio responde 404, nunca a través de un subdominio comodín. `delSite` de uno de esos subdominios borra también su carpeta.
- **`QUERY()` y `COOKIE()` leen como un script:** `&` separa los parámetros, no `;`, un `%` sin dos dígitos hexadecimales se queda tal cual, y solo cuentan los 1000 primeros. Dan `''` donde los scripts podrían leer valores distintos: un nombre repetido con otro valor (`QUERY()`), como array (`id[]`) o con una grafía que PHP toma por la misma (`id.x` por `id_x`), y una cookie con `%XX`, entre comillas dobles o con espacios alrededor.
- **Revise sus guardas:** una que deja pasar lo que reconoce (`QUERY('id').matches('^[0-9]+$')`) detiene esos casos; una que detiene lo que reconoce (`QUERY('role') != 'admin'`) los deja pasar.
- **Redirecciones:** una cuyo host empieza por `.` o tiene `..`, porque un valor no da nada (`https://{SUBDOMAIN}.example.org/` en la raíz de un sitio), responde 500. El log avisa de las reescrituras donde puede pasar.
- **Un `#` en un destino empieza su fragmento:** la consulta de la petición va antes que él, no se añade el URI pedido, y un destino interno se sirve sin él (respondía 404).
- **API:** un `POST` a `/admin:` sin `u` o sin `p`, o a `/admin:inside:` sin acción, responde 400 (era la página, con 200). `addIndex` de un índice que ya está responde 400 `"Index unchanged"`.
- **Nombres:** cada etiqueta de un sitio puede tener 63 bytes, y se acepta un sitio cuyo nombre solo cubre un comodín.
- **Con `TURBO_DIR`,** un `M` con una carpeta detrás de `{TURBO_CURRENT_DIR}` lleva a esa carpeta del directorio de trabajo.
- **`turbo.denials`:** el bloqueo que un cliente comparte con su red nombra la red (`198.51.100.0/24`, o `*`). Pasados 100 000 clientes, los logins fallidos de los nuevos se cuentan juntos, como `*`.

### Correcciones

- **Panel:** todo el cuerpo de `hardUpload` está limitado (`MBB` más 80 KiB); editar una cabecera o un preprocesador con otras mayúsculas lo sustituye; un dominio sin su `@` aparece en la lista, con sus subdominios.
- **Certificados:** lo que Certbot estaba haciendo cuando `setM` cambia el directorio de sitios no se usa en el nuevo, y Certbot termina cuando Turbo se para.
- **Modo dx:** un worker que está arrancando ya no sobrevive a Turbo. `dx-lua` 0.3.3 vuelve a leer un script reescrito en su sitio con su fecha anterior.
- **Windows:** otro proceso no puede abrir los archivos temporales de los CGI.

## v2.5.2

La primera versión publicada con binarios después de v2.3.rc3. Corrige lo que encontró una revisión de v2.5.1; entre ello, una cabecera escrita con `SUBDOMAIN` que dejaba al cliente elegir adónde iba un navegador.

### Al actualizar

- Sustituya el binario, y compile `dx-lua` 0.3.2 si lo usa. Volver a v2.5.1 no necesita nada.
- **Las expresiones de `Refresh`, `Location` y `Content-Location`** no admiten `SUBDOMAIN` ni `FIRST_SUBDOMAIN`, salvo en `oneOf` y en las condiciones. Con una en `turbo.config`, el sitio responde 500 hasta que se cambia, y el log lo dice: redirija con una reescritura.
- **`REQUEST_URI` vuelve a ser lo que pidió el cliente,** sin los parámetros que fija la reescritura, que están en `QUERY_STRING`: `/x?role=admin&z=1` a través de `/x` → `/app.cgi?role=user` da `REQUEST_URI=/x?z=1` y `QUERY_STRING=z=1&role=user`. Un CGI que lee sus parámetros de `REQUEST_URI` tiene que leer `QUERY_STRING`.
- **El host de una redirección** no admite `{REWRITE}` ni una `\`. En `turbo.config`, un destino escrito como texto se descarta con un aviso, y una expresión responde 500.
- **`urlencode` en el destino de una reescritura** ya no se codifica dos veces.
- **Turbo no arranca** cuando `TURBO_HTTP_ADDR` y `TURBO_HTTPS_ADDR` son la misma dirección.
- **Panel:** por HTTPS, un host sin certificado recibe `Strict-Transport-Security: max-age=0` también cuando ya no está en `PA`. `hardUpload` responde 400 si el directorio de sitios cambió durante la subida.
- **`dx-lua` 0.3.2:** cada worker reserva 256 MiB de pila (usa unos 116 MiB como mucho, en Linux), `table.insert` fuera de 1 a `#t + 1` es un error, y un `Content-Length` que devuelve un script se descarta.

### Correcciones

- **Reescrituras:** una dirección IPv6 en el host de una redirección va entre corchetes, y una ruta larga en mayúsculas ya no retiene las demás peticiones en Windows y macOS.
- **Parada:** una señal para Turbo aunque un disco no responda.

### En el repositorio

- Los binarios publicados llevan de nuevo la versión en el nombre: `turbo-v2.5.2-linux-amd64`, `turbo-v2.5.2-linux-arm64` y `turbo-v2.5.2-windows-x64.exe`.

## v2.5.1

Commit `fb3a595` de `main`, sin binarios. Corrige fallos de seguridad de v2.5 y de versiones anteriores: **actualice cuanto antes.**

### Al actualizar

- Sustituya el binario, y compile `dx-lua` 0.3.1 si lo usa. Volver a v2.5 no necesita nada.
- **Una clave de la sección de un sitio que no es una lista invalida `turbo.config`:** Turbo no arranca, y dice dónde está. Las listas son `!`, `=`, `$`, `.`, `?`, `-` y `&`, escritas exactamente así; con otro nombre (`"Preprocessors"`), los scripts del sitio se servían como texto. Un ajuste cuyo nombre no existe (`"pa"` por `"PA"`) recibe un aviso.
- **Una reescritura a `https://{SUBDOMAIN}.{FIRST_DOMAIN}/…`, o con `{FIRST_SITE}` ahí,** responde 500 a lo que no llega por un alias ni por un dominio comodín. Escriba el resto del host con `{DOMAIN}` o `{SITE}`, o como texto; el log avisa de esas reescrituras.
- **`quoted` se rechaza en la cabecera `Refresh`:** con una en `turbo.config`, el sitio responde 500 hasta que se cambia. Use `urlencode` u `oneOf`.
- **A través de una reescritura cuyo destino tiene consulta,** `REQUEST_URI` lleva la consulta de `QUERY_STRING` (v2.5.2 volvió a cambiarlo).
- **Cuerpos de las peticiones de los scripts:** un cliente puede ocupar una cuarta parte de la memoria y de los archivos temporales reservados para ellos (un /48 de IPv6, la mitad); más allá, 503 con `Retry-After`. Detrás de un proxy, todos los clientes comparten esa cuarta parte: 8 MiB en memoria, y 256 MiB en archivos, o cuatro cuerpos de `MBB` si es más.
- **Con `TURBO_DIR`,** un `M` con `{TURBO_CURRENT_DIR}` en el `turbo.config` de ese directorio no se sigue, y el log lo dice (v2.5.3 lo cambió para uno con una carpeta detrás).
- **`setM`** rechaza un directorio cuyo `turbo.config` lleva de vuelta al que está en uso. Cambie su `M`, o borre ese archivo para conservar los ajustes en uso.
- **"Save configuration"** responde con un error, y no sustituye nada, cuando el `turbo.config` que hay no se puede leer.
- **`R` y `W`** se rechazan para el sitio `*`, y se descartan de `turbo.config` con un aviso.
- **`/carpeta/index.html`** se sirve, y no se redirige a `/carpeta/`, donde otro índice va antes que él.
- **Panel por HTTPS:** sin un certificado que cubra su host, envía `Strict-Transport-Security: max-age=0`, para que el navegador pueda volver a HTTP.
- **Logs:** un campo vacío de `turbo.visits` es `""`, y `turbo.visits` y `turbo.denials` no pueden ser tuberías.
- **`dx-lua` 0.3.1** escribe los números como Lua (`1.5`, `1e+14`): para enteros de 15 cifras o más, use `string.format("%d", n)`. Cada worker reserva 128 MiB de pila.

### Correcciones

- **Workers dx:** un script con una recursión sin fin recibe un 500 en lugar de terminar su worker, y una tubería con el nombre de un script responde 404.
- **Directorio de sitios:** un `M` que nombra un disco aún sin montar se vuelve a intentar en cada recarga.
- **Certificados:** una recarga conserva el que está en uso cuando sus archivos no se pueden cargar, una cadena corregida se pone en uso, y uno caducado del panel ya no va antes que los válidos de los sitios.
- **Panel:** avisa cuando un reemplazo de caracteres cambiaría el nombre de un tipo MIME, una cabecera, un alias o un preprocesador.
- **Discos lentos:** ya no impiden que Turbo acepte conexiones, ni que se pare cuando se le pide.

### En el repositorio

- `release.sh` y los scripts de `deploy/` son ejecutables, y la integración continua lo comprueba.

## v2.5

Commit `0d6d7a7` de `main`, sin binarios. Corrige un fallo de seguridad de v2.4.3 y v2.4.4 (una sesión del panel robada podía quitar el HTTPS de un sitio): **actualice cuanto antes.**

### Al actualizar

- Sustituya el binario.
- **Volver a v2.4.4:** borre antes las expresiones, porque envía las de las cabeceras como texto y descarta las de las reescrituras. Las extensiones con un preprocesador `dx>` responden 500 allí.
- **Una cabecera cuyo valor empieza por `=` es una expresión.** Con una de `turbo.config` que no es válida, el sitio responde 500 hasta que se cambia: escriba el texto entre comillas (`"X-Name": "='=text'"`).
- **Un preprocesador cuyo valor empieza por `dx>`** funciona en el modo dx; v2.4.4 lo rechazaba.
- **Redirecciones:** el host de una reescritura a `http(s)://` solo admite los nombres del sitio (`{DOMAIN}`, `{SITE}`…), `{SUBDOMAIN}` o `{FIRST_SUBDOMAIN}` seguidos de un `.` y el resto del host, o una lista de hosts (`oneOf`), y no puede empezar por `/`, `\`, `?` ni `#`. `{TURBO_CURRENT_DIR}` se rechaza en cualquier reescritura. `addRewrite` responde 400, y las de `turbo.config` se descartan con un aviso.
- **Contraseña actual:** hace falta para `addRewrite` con una expresión (en `c`), para desactivar el HTTPS de un sitio (`cfgS`) y para lo que detiene una renovación (en `b`): un `cfgE` vacío, `cfgA`, o `y` de `cfgC` y `cfgPC`. `cfgS` solo admite en `a` `"0"` o `"1"`.
- **Una clave de `turbo.config` que no es el nombre de un sitio ni de un subdominio** (`Example.com`, `example.com.`) invalida el archivo: Turbo no arranca, y dice dónde está. Escríbala en minúsculas, como su carpeta, con `*` donde la carpeta de un comodín tiene `#`.
- **Un preprocesador de `turbo.config` que no se puede usar** (`"php "`, `"php."`, `"blade.php"`) hace que su extensión (`php`) responda 500, salvo que otra entrada de ella se pueda usar; sus archivos se servían como texto.
- **Nombres rechazados:** un alias que es una dirección IP (se descarta de `turbo.config`) y, con solo redes en `PA`, un sitio nuevo `*` o `localhost` y un alias nuevo `localhost`. Los que ya había se quedan, con un aviso.
- **Login:** un navegador recibe solo `ok`; un cliente de la API (sin `Sec-Fetch-Site` ni `Origin`) recibe el token en el cuerpo, como antes.
- **Logs:** cada línea de `turbo.denials` tiene la hora Unix detrás de quién. La salida de error de los CGI va agrupada al log, con un recuento una vez por minuto.
- **Plazas CGI (`CGP`):** mientras otros esperan, un cliente (una dirección IPv4 o un /64 de IPv6) puede ocupar una cuarta parte, y un /48 de IPv6 la mitad. Detrás de un proxy, todos los clientes son uno.
- **CGI:** `Status` cuenta con cualquier combinación de mayúsculas, `Trailer` se descarta, y la cabecera `ok` de la API no les llega. Los errores propios de Turbo para un script (413, 500, 503, 504) van sin las cabeceras del sitio sobre cómo guardar o decodificar un cuerpo.
- **Otras respuestas:** un FIFO, un socket o un dispositivo en la carpeta de un sitio recibe 404, y `cfgC` y `cfgPC` con `a=0` responden 400 mientras Certbot trabaja en ese certificado.

### Novedades

- **Expresiones en cabeceras y reescrituras** ([§6.3 de la API](API_SPECIFICATION.es.md#63-expresiones-en-cabeceras-y-reescrituras)): el valor de una cabecera o el destino de una reescritura calculados en cada petición, en un subconjunto de CEL. Una que falla responde 500. Las cabeceras de la petición que lee se añaden a `Vary`.
- **Modo dx de los preprocesadores** ([§6.4](API_SPECIFICATION.es.md#64-el-modo-dx-workers-que-turbo-mantiene)): un programa que sigue en marcha y toma una petición tras otra, con los límites de un CGI. El primero, `dx-lua`, ejecuta Lua en un sandbox, con cuerpos de hasta 8 MiB; se compila desde `dx/`, y no viene en las versiones publicadas.

### Correcciones

- **Panel:** una acción cuya sesión se cierra entretanto no se aplica, y una subida mantiene abierta su sesión.
- **CGI:** las peticiones que esperan una plaza la reciben en su orden de llegada.
- **Archivos:** en macOS, las reescrituras toman una letra y su acento por separado por la misma letra acentuada. Los desafíos ACME se sirven tal cual, también con un preprocesador para los archivos sin extensión.
- **Windows:** el Ctrl+C de la consola ya no termina los CGI antes de que Turbo se pare.

### En el repositorio

- Carpetas nuevas: `internal/expr` (las expresiones) y `dx/` (`dx-core` y `dx-lua`, con Rust 1.88 o posterior, que Turbo en sí no necesita).

## v2.4.4

Commit `0e1668c` de `main`, sin binarios. El servidor es el mismo que en v2.4.3.

### Al actualizar

- Sustituya el binario, y nada más.

### Novedades

- El panel y el sitio de ejemplo tienen un isotipo nuevo. Una copia de `turbo.dev` en el directorio de sitios sigue mostrando su propio `admin/i.png`.

### En el repositorio

- El código y sus pruebas están en `server/`, y la configuración de ejemplo en `server/testdata/config/v2-example.json`. `go build .` funciona como antes.

## v2.4.3

Commit `c82106e` de `main`, sin binarios. Corrige fallos de seguridad de Turbo y de Go (1.26.11): **actualice cuanto antes.**

### Al actualizar

- **Contraseña actual:** hace falta para `addRewrite` a `http://` o `https://` (en `c`), y para `addDenied` y `cfgS` con `a=0` (en `b`).
- **`hardUpload`:** `b` tiene que ir antes que el primer archivo, o la respuesta es 400. Es 500, y no 400, cuando la carpeta del sitio no admite la subida.
- **Las carpetas sin su `/` final** se redirigen a la misma ruta con ella: 301, o 308 para los métodos con cuerpo.
- **`setP` y `setU` responden 400** con `TURBO_PASSWORD` o `TURBO_USER` definidas: cambie la variable y reinicie Turbo.
- **Una sesión abierta por HTTP** vuelve a iniciarse cuando se llega al panel por HTTPS. La cabecera `ok` de un cliente de la API vale en ambos.
- **En un sitio con preprocesadores,** una ruta con `~` y un dígito, con `:` o con una extensión fuera de ASCII responde 404 en todos los sistemas. En Linux, si el disco de los sitios ignora las mayúsculas, también lo hacen las reescrituras, y se rechazan los nombres especiales de Windows.
- **Las extensiones con un punto dentro** (`blade.php`, `tar.gz`) se rechazan para un preprocesador o un tipo MIME. En `turbo.config`, un preprocesador así no ejecuta nada, y un tipo MIME así se descarta.
- **Cabeceras:** un sitio no puede poner `Content-Length`, `Transfer-Encoding`, `Connection`, `Keep-Alive`, `Proxy-Connection`, `TE`, `Trailer` ni `Upgrade` (400 `"Header reserved"`; se descartan de `turbo.config` con un aviso).
- **Nombres rechazados:** un sitio o un subdominio que es una dirección IP, que solo sirve el sitio `*`, y los subdominios `fullchain.pem`, `privkey.pem`, `fullchain.pem.new` y `privkey.pem.new`.
- **`Host` con un puerto mayor que 65535:** 400. Un URI que pasa de `MUB` recibe siempre 414, y no 431.
- **Cuerpos de las peticiones de los CGI en archivos temporales:** 1 GiB en total, o 16 cuerpos de `MBB` si es más; más allá, 503 con `Retry-After`.
- **Compilar desde el código** necesita Go 1.26.11.

### Novedades

- **Archivos precomprimidos** (`cfgZ`, "Precompressed" en el panel, `"Z"` en `turbo.config`): un sitio puede servir el `<archivo>.br` o el `<archivo>.gz` que hay junto a un archivo. Está desactivado por defecto, y Turbo no hace las copias.
- **`WFT`** (`setWFT`, "File write" en el panel): el tiempo para enviar un archivo, aparte de `WT`, de 100 ms a 24 h. Con `0s`, el valor por defecto, se aplica `WT`.
- **"Delete SSL" puede dejar además de usar el certificado en el acto** (`cfgC` con `a=0` y `x=1`). Sin `x`, se usa hasta que se instala otro o Turbo se reinicia.
- **`cfgE` con un valor vacío** quita el e-mail de un sitio: su certificado se queda, y ya no se renueva.

### Correcciones

- **Archivos:** con el binario de Linux y los sitios en un volumen de Windows, ya no se sirve un script como texto ni se salta una reescritura. `/index.html` solo se redirige a su carpeta donde es un índice del sitio.
- **Subidas:** `@` conserva sus permisos, y se descartan los nombres con caracteres de control o UTF-8 inválido. El arranque vuelve a poner una `@` que una parada dejó apartada, y borra las carpetas temporales de más de una hora.
- **Certificados:** los archivos que no se pudieron cargar se leen de nuevo hasta que se puede, uno nuevo se puede instalar en otro volumen, y un adaptador DNS tiene 10 minutos, no 3.
- **API:** `cfgC` guarda el e-mail y el adaptador juntos o ninguno, y `cfgPC` con `a=0` responde 400 si no puede borrar los archivos.
- **`turbo.config`:** `CIL` y `CIS` escritos como números se migran del formato antiguo, y el error de un archivo roto nunca muestra `P`.
- **Panel:** una contraseña nueva se escribe dos veces, y una subida se abandona tras 30 s sin avanzar, no 30 s después de empezar.
- **Velocidad:** una petición da menos trabajo, y un disco lento retiene menos a las demás. Al parar, una segunda señal termina la espera de las peticiones en curso.

### En el repositorio

- `release.sh` firma `SHA256SUMS` si está definida `TURBO_RELEASE_SIGNING_KEY`, las pruebas se ejecutan también en macOS, y [TESTING.md](TESTING.md) dice cómo ejecutarlas.

## v2.4.2

Commits `ac63977` y `15dcff2` de `main`, sin binarios. Corrige fallos de seguridad, descritos en los avisos del repositorio: **actualice cuanto antes.**

### Al actualizar

- **La contraseña por defecto (`Admin`) solo inicia sesión desde la propia máquina,** por `localhost`, una dirección de loopback o un host de `PA`, y sin un proxy delante (si no, 403 con `X-Turbo-Login: local-only`). Ponga la suya antes de actualizar (o `TURBO_PASSWORD`), o entre por un túnel SSH. Un proxy en la misma máquina debe enviar `X-Forwarded-For`, `Forwarded` o `X-Real-IP`.
- **Contraseña actual:** hace falta para `addMIME` y `addHeader` (en `c`), y para `delMIME` y `delHeader` (en `b`).
- **La quinta contraseña actual errónea en una sesión la cierra** (`X-Turbo-Login: required`), y ya no bloquea los logins de la IP.
- **La cabecera `ok` con una sesión nueva** solo va a los clientes de la API, y un login desde otro origen recibe 403.
- **Sus propias páginas en `turbo.dev/`** solo se envían con `frame-ancestors 'none'`: deles una `Content-Security-Policy`. Los demás archivos del panel no ejecutan scripts, y la política de un sitio en el host del panel se suma a la del panel.
- **Las plantillas de error van en un sandbox:** no pueden redirigir con un `meta` refresh, enviar formularios ni abrir ventanas.
- **Una lista escrita directamente en un sitio de `turbo.config`,** fuera de su sección `""`, invalida el archivo: Turbo no arranca.
- **`setM` responde 400,** y no cambia nada, si la configuración del directorio nuevo no se puede aplicar. `M` lleva por dos directorios como mucho, contados desde el de inicio.
- **HTTP:** un `Host` que no lo es, y `CONNECT`, reciben 400. TLS 1.2 solo admite suites AEAD (AES-GCM, ChaCha20-Poly1305).
- **CGI:** detrás de una reescritura con consulta, no reciben los parámetros del cliente con los mismos nombres. La salida de uno que sigue en marcha se envía según llega, en trozos por HTTP/1.1. Los cuerpos ocupan 32 MiB de memoria en total, y el resto va a archivos temporales.
- **Certbot** y sus hooks no reciben las variables `TURBO_*`.
- **IP denegadas:** se rechaza una dirección IPv6 de `::/64`, porque `::1` está ahí.
- **Compilar desde el código** necesita Go 1.26.10.

### Correcciones

- **Sitios:** uno que `turbo.config` nombra sin una sección propia tiene `index.html` como índice, uno cuya carpeta vuelve con otras mayúsculas recupera sus ajustes, y una red que no responde ya no desactiva los sitios que están en ella.
- **Certificados:** cada nombre recibe el válido de su sitio antes que uno caducado de otro, los renovados fuera de Turbo se usan en menos de 30 s, y los sitios con el mismo e-mail comparten una cuenta ACME (`turbo.certificates/_acme-accounts/`).
- **Configuración:** una `P` en claro ya no cierra las sesiones en cada recarga, se conserva un e-mail con `+`, y el error de un archivo inválido nunca muestra `P` ni `PH`.
- **Limitador:** pasadas sus 200 000 entradas, un cliente nuevo comparte la cuenta de su red, y no una con todos los demás clientes nuevos.
- **Límites:** Turbo avisa de un `RT`, `WT`, `RHT` o `IT` de 0, que significa sin límite.

### En el repositorio

- Toda vulnerabilidad se comunica en privado ([SECURITY.md](SECURITY.md)), y `upstream.yml` vigila las versiones nuevas de Go.

## v2.4.1

Commits `775a809` y `5bc3b9e` de `main`, sin binarios. Corrige fallos de seguridad, descritos en los avisos del repositorio: **actualice cuanto antes.**

### Al actualizar

- **Contraseña actual:** hace falta (en `b`) para las plantillas de respuesta y los reemplazos de caracteres (`addHttpCodeResponse`, `delHttpCodeResponse`, `addCharsReplace`, `delCharsReplace`).
- **Reemplazos de caracteres:** las acciones que piden la contraseña actual, los `cfg<CLAVE>`, `hardUpload` y los parámetros `s` y `d` toman sus valores tal como llegan: un cliente de la API los envía codificados como URL, sin tokens. Un reemplazo para letras o dígitos se rechaza, y se descarta de `turbo.config`.
- **Contraseñas:** una nueva tiene de 12 a 64 bytes; la que está en uso sigue valiendo. Con una `TURBO_PASSWORD` de más de 64 bytes, o un `TURBO_USER` de más de 24, o con caracteres de control en ellos, Turbo no arranca.
- **Sesiones:** duran 12 horas como mucho. Cambiar las credenciales (`setU`, `setP`, `setM`) o `closeSessions` termina también la sesión de quien lo pide, y la respuesta trae una nueva, que un cliente de la API toma de la cabecera `ok`.
- **`PA` con redes y sin host:** el panel solo responde en una dirección IP o en `localhost`. Para llegar a él por un nombre, añada el nombre a `PA`.
- **Un `turbo.config` inválido impide arrancar:** uno con un sitio o una lista que no es un objeto JSON, con un `M` que nombra un directorio que no existe o no se puede listar, o con caracteres de control en `M` (en JSON, `"D:\turbo"` contiene un tabulador: escriba `\\` o `/`).
- **Un sitio cuya carpeta se borra** sigue en `turbo.config` con sus ajustes, y no se puede volver a crear hasta que `delSite` lo olvida. `sites` los lista bajo `~`.
- **Las páginas de error** llevan una `Content-Security-Policy` sin scripts, en cualquier host.
- **Plazas CGI:** como mucho una cuarta parte (al menos una; la mitad para un /48 de IPv6) espera a un cliente que lee despacio; más allá, sus respuestas se cortan. Detrás de un proxy, todos los clientes son uno.
- **Variables de los CGI:** no les llegan las cabeceras de la petición con `_` en el nombre, y `HTTP_HOST` y `SERVER_NAME` son el host en minúsculas, sin su punto final.
- **IP:** una dirección IPv6 denegada deniega su /64, y los /64 de un /48 comparten un límite de 20 logins fallidos en 10 minutos.
- **Una petición cuyo destino no empieza por `/`** recibe 400.
- **Logs:** los errores de las conexiones, de TLS y de los CGI salen agrupados, con un recuento una vez por minuto.
- **La unidad systemd** limita más lo que pueden hacer Turbo y sus CGI: ni otras carpetas personales ni dispositivos, y archivos que otros usuarios no pueden leer. Vuelva a instalarla según sus comentarios (`/home/server` con `0750`), y compruebe que sus CGI siguen funcionando.

### Novedades

- **"Close every session"** (`closeSessions`), en "General settings". Pide la contraseña actual.
- **"Sites without their folder"** en el panel: los sitios que Turbo conserva sin su carpeta, y que puede olvidar.

### Correcciones

- **Sitios:** uno cuya carpeta desaparece un momento, o no se puede leer, recupera con ella sus ajustes; volvía con los de por defecto, sus scripts servidos como texto. Un disco lento ya no retiene las peticiones durante una recarga.
- **CGI:** un script libera su plaza cuando termina, y no cuando su cliente ha leído la respuesta: hasta 256 MiB de ella esperan en memoria y en un archivo temporal.
- **HTTP/2:** se cierra una conexión donde no se puede escribir nada durante 30 s, o que no responde a un PING en 15 s.
- **Configuración:** se conserva el HTTPS de un sitio cuyo certificado aún no se puede cargar.
- **Parada:** los CGI que siguen en marcha tras 10 s terminan con Turbo.

### En el repositorio

- `release.sh` necesita `govulncheck` (salvo con `TURBO_RELEASE_WITHOUT_GOVULNCHECK=1`), y comprueba que cada binario es del commit etiquetado.

## v2.4

Commit `57cbb3c` de `main`, sin binarios. Corrige fallos de seguridad y de estabilidad de v2.3.rc3, descritos en los avisos del repositorio: **actualice cuanto antes.** Los commits `9307623` ("v2.3.rc4.") y `808dc6f` (el primer "v2.4.") tienen solo una parte: si compiló uno de ellos, actualice también; su `turbo.config` ya tiene el formato nuevo.

### Al actualizar

**Pasos, desde v2.3.rc3**

1. **Haga una copia de la carpeta de sitios,** incluido `turbo.config`. La copia del paso 2 no tiene los certificados ni el contenido de los sitios.
2. **`turbo.config` cambia de formato.** Turbo convierte el antiguo en memoria. El primer guardado desde el panel conserva el original como `turbo.config.v1.bak` (`0600`) y escribe el nuevo, marcado con `"^": {"v": "2"}`. La copia tiene la contraseña en claro si la tenía el original: bórrela cuando ya no vaya a volver atrás.
3. **Para volver atrás,** restaure `turbo.config.v1.bak` como `turbo.config`. Con el archivo nuevo, v2.3.rc3 toma `CIL` y `CIS` por unidades de 10 ms (10 veces más largos), ignora la contraseña guardada (es `Admin` o `TURBO_PASSWORD`), prueba los índices en orden aleatorio y no aplica `PA`.
4. **Dé al panel un host propio** en `PA`, que no sirva ningún sitio, y cambie las credenciales por defecto: v2.3.rc3 no guardaba la contraseña, que vuelve a ser `Admin` (o `TURBO_PASSWORD`) tras actualizar.
5. **Lea el log tras el primer arranque:** lo que no se puede usar se descarta con un aviso, y el siguiente guardado lo deja fuera de `turbo.config`.

**Configuración**

- Turbo no arranca con un `turbo.config` que no es válido o no se puede leer, cuyo `PA`, `U`, `PH` o `"^"` no se puede usar, o que solo apunta a un directorio que no puede usar, ni con una carpeta de sitios que no se puede leer; en marcha, conserva la configuración en uso. Usaba los valores por defecto, `Admin` incluido.
- Un `turbo.config` editado a mano se aplica entero cuando cambia: lo que ya no está deja de aplicarse, y lo que se cambió en el panel y no se guardó se pierde.
- Cambiar el directorio de sitios (`setM`) a uno sin `turbo.config` conserva los ajustes en uso.
- Un preprocesador de `turbo.config` que no se puede usar, o cuyo programa falta, hace que su extensión responda 500.
- Nombres rechazados: los sitios `turbo.dev`, `turbo.panel`, `turbo.certificates`, `turbo.config`, `turbo.visits` y `turbo.denials`; un sitio `c.a.b` junto con el subdominio `c` de `a.b`; y un alias con el host de un sitio.
- Turbo no arranca con `TURBO_USER` o `TURBO_PASSWORD` vacías, ni si no puede abrir el puerto 80.

**Panel y API**

- El panel, los mensajes de la API y los logs están en inglés, también las claves de las líneas del log. `setC` confirma con `a=overwrite`. Actualice los clientes y scripts que los comparan.
- Login solo por `POST /admin:`, con 4 KiB como mucho, y cierre de sesión solo por `POST /admin:signout:`. La sesión va en una cookie (`turbo_session`; por HTTPS, `__Host-turbo_session`) o en la cabecera `ok`, nunca en la URL; es de su IP, termina tras 10 minutos sin uso, y con la cookie un `POST` tiene que venir del mismo origen (403).
- Contraseña actual: hace falta en `b` para cada `set<CLAVE>`, `delPreprocessor`, `hardUpload`, `delSite` y `cfgC` y `cfgPC` con `a=0`, y en `c` para `addPreprocessor`.
- Cinco logins fallidos desde una IP en 10 minutos bloquean sus logins: 429 con `Retry-After`, de 1 a 15 minutos. 503 si hay demasiadas comprobaciones a la vez.
- `PA` combina hosts **y** redes: una petición necesita uno de cada. Un host de `PA` no puede servir un sitio.
- Por HTTP, un panel cuyo host tiene certificado redirige a HTTPS (301, o 308 para un `POST`): use `https://` en los clientes de la API. Por HTTPS envía `Strict-Transport-Security` con un año de duración. Ya no envía cabeceras CORS (`default://home`), ni se puede mostrar en un `iframe`.
- Respuestas nuevas: 400 por parámetros que faltan o no se pueden leer, caracteres de control, UTF-8 inválido o un valor que no cambia; 413 por un cuerpo demasiado grande; 202, y no 400, mientras se emite un certificado. `addDenied` rechaza su propia IP (`"Current IP"`), `0.0.0.0` y `::`, y `cfgR` y `cfgW` son solo para la raíz de un sitio.
- `hardUpload` sustituye toda la `@` o, si algo falla, nada. Admite hasta 9999 archivos, y enumera los nombres que descarta.
- Reemplazos de caracteres: un token tiene al menos 2 caracteres y ninguno reemplazado, no puede solaparse con otro, y nunca se aplica a las credenciales.

**Hosts, rutas y reescrituras**

- Un subdominio sirve solo su propio host: los niveles más profundos necesitan un comodín (`*.api`, o el `*` del sitio).
- Un `Host` con caracteres fuera de `[a-z0-9.-]` recibe 404, y una dirección IP solo la sirve el sitio `*`.
- 404 para una ruta con `..`, `\`, `%2F`, `%5C`, caracteres de control, un `%` inválido o UTF-8 inválido, un segmento que acaba en `.` o en espacio, o un archivo con una `/` detrás; en Windows, también con `:`, un nombre de dispositivo o `~` y un dígito. Los índices y las subidas rechazan esos nombres en todos los sistemas.
- Las extensiones de los preprocesadores y de los tipos MIME coinciden en mayúsculas o minúsculas.
- El origen de una reescritura se compara con la ruta decodificada: guarde de nuevo `/a%20b` como `/a b`. En un destino interno, un `%` literal se escribe `%25`. Un origen que acaba en `/` toma también la carpeta sin ella.
- Las palabras clave de un destino se codifican según el lugar donde van, y `{REWRITE_COMPLEMENT}` en la ruta toma solo la ruta: compruebe que sus reescrituras siguen dando la URL que espera. Una con una palabra clave desconocida, o que no empieza por `/`, `http://` ni `https://`, se descarta.
- Una redirección con ruta o consulta va a ese destino exacto. A un dominio solo se le añade el URI pedido.
- Los índices se prueban en el orden en que se añadieron, y un sitio nuevo tiene `index.html`.

**Límites y scripts**

- `MUB`, `MHB` y `MBB` se aplican de verdad: compruebe que los suyos no son demasiado bajos. Por HTTP/2, cada campo de cabecera cuenta 32 bytes más. Un formulario que no es multipart puede tener 10 MiB como mucho, y uno multipart 1000 partes.
- `CIL` y `CIS` son milisegundos (la migración los multiplica por 10). Una IP puede hacer `CII` peticiones por `CIS`; pasadas esas recibe 429 y se bloquea 5 s, y un /64 de IPv6 cuenta como un cliente: suba `CII` si su tráfico lo necesita.
- `CIS`/`CII` ≤ 66, `CII` ≤ `CIS` y `RHT` ≤ `RT`/2 se cumplen siempre: si `turbo.config` los incumple, `CII` o `RHT` vuelve a su valor por defecto. `RHT` e `IT` a 0 usan `RT`.
- Como mucho corren `CGP` CGI a la vez (por defecto 4 por CPU, al menos 16); por encima, 503 tras 2 s. Un CGI tiene `WT` para ejecutarse (504) y `MBB` para su cuerpo.
- CGI: `SCRIPT_NAME` es la ruta URL del script, `PATH_INFO` está vacío, y lo que un script lanzó termina con él cuando se acaba `WT` o su cliente se va. Un `Status` mal formado da un 500. Las cabeceras de un sitio ganan a las de sus scripts, y `Server` es siempre `OKZGN Turbo`.

**HTTPS y certificados**

- TLS 1.2 como mínimo, sin 3DES ni intercambio de claves RSA. Se rechazan los certificados con número de serie negativo, y las claves RSA de menos de 1024 bits.
- Se rechaza una conexión por IP, sin SNI o para un nombre sin certificado. Un alias necesita uno que lo cubra.
- Solo redirigen a HTTPS los sitios que lo tienen activado y con un certificado que cubre el host.
- Certbot se ejecuta solo cuando se le pide, necesita un e-mail, admite solo adaptadores `dns-<proveedor>` y trabaja en una carpeta por sitio. El Certbot de snap no funciona con la unidad de referencia: instálelo con apt o pip.

**Sistema**

- "Denied IP" bloquea de verdad.
- `turbo.visits` y `turbo.denials` no vienen con el repositorio: créelos para tener esos logs, que empiezan como mucho 30 s después. Un campo con espacios va entre comillas. Los mensajes de la consola tienen otro formato, y el primero dice la versión, el commit y el Go.
- La unidad systemd corre con el usuario `turbo`, no root, con el binario en `/usr/local/bin/turbo`, las credenciales en `/etc/turbo/credentials` y `turbo.dev` de solo lectura, que tiene que existir: vuelva a instalarla según sus comentarios.

### Novedades

- **Certificados:** renovación automática 30 días antes de que caduquen, uno para cada nombre (SNI), y HTTPS para el host propio del panel, con "Panel certificate" (`cfgPC`, `PCE`, `PCA`) o los archivos de `turbo.panel`.
- **Panel:** `PA` lo limita a unos hosts o redes, y su contraseña se guarda como un hash (`PH`).
- **Ajustes:** `TURBO_HTTP_ADDR` y `TURBO_HTTPS_ADDR` fijan dónde escucha Turbo, `CGP` limita los CGI, y `CGL` las peticiones por segundo de todos los clientes (desactivado por defecto; por encima, 503).
- **Go 1.26** en `customNetHttp`, con sus correcciones de seguridad ([PATCHES.md](customNetHttp/PATCHES.md)), y una unidad systemd (`deploy/turbo.service`).

### Correcciones

- **Archivos:** ninguna ruta, reescritura ni enlace sale de la `@` de su sitio, y se sirven los nombres con espacios o acentos.
- **Estabilidad:** un cliente o un disco lento ya no retiene las demás peticiones, y varios bloqueos y caídas han desaparecido. `SIGTERM` y Ctrl+C dan hasta 10 s a las peticiones en curso.
- **Guardado:** `turbo.config` se escribe entero o nada, en un orden fijo, con `0600`, y lo que sobrescribiría se conserva en `turbo.config.<fecha>.bak`.
- **CGI:** les llegan los cuerpos sin longitud, y también `TMPDIR`, `TEMP` y `TMP`.
- **HTTP:** se reconocen un `Host` en mayúsculas o con punto final, las peticiones en forma absoluta, los nombres `xn--` y las IP denegadas en cualquier forma.
- **Certbot:** su desafío se responde sean cuales sean las reescrituras y redirecciones del sitio, y se aceptan los e-mails con `+`.

### En el repositorio

- Integración continua en GitHub Actions. `release.sh` necesita la etiqueta de la versión en `HEAD` y un árbol limpio.
