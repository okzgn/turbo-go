![Icono de Turbo](turbo.icon.nano.png)

# Turbo

![Licencia: AGPL v3](https://img.shields.io/badge/License-AGPL_v3-blue.svg)
![Versión de Go](https://img.shields.io/github/go-mod/go-version/okzgn/turbo-go)
![Estado: estable](https://img.shields.io/badge/Status-Stable-green)

[English](README.md) | **Español**

Un servidor web HTTP multiplataforma, en un solo binario y con una interfaz visual para administrarlo en tiempo real.

![Interfaz de Turbo](turbo.gui.png)

## Características Principales
- **Sitios:** dominios ilimitados, subdominios comodín multinivel y alias, que se administran desde el panel y se aplican al momento.
- **HTTPS:** certificados que Turbo consigue y renueva por sí solo de Let's Encrypt, o con Certbot; TLS 1.3, y TLS 1.2 solo con cifrados modernos; HTTP/2.
- **Scripts:** un CGI para cada petición (PHP, con `php-cgi`), o un worker que Turbo mantiene en marcha, como `dx-lua` para Lua en un sandbox ([modo dx](./API_SPECIFICATION.es.md#64-el-modo-dx-workers-que-turbo-mantiene)).
- **Aislamiento:** en Linux y Windows, los scripts de cada sitio se ejecutan con un usuario del sistema propio, que no puede leer otros sitios ni los ajustes de Turbo ([usuarios de los sitios](#usuarios-de-los-sitios)).
- **Proxies inversos:** a cada ruta de un sitio puede responder otro servidor o un puerto interno, con WebSockets y eventos ([proxies](#proxies)).
- **Personalización:** reescrituras de URI, cabeceras (fijas o [calculadas en cada petición](./API_SPECIFICATION.es.md#63-expresiones-en-cabeceras-y-reescrituras)), tipos MIME, índices, páginas de error y archivos precomprimidos (`.br`, `.gz`).
- **Protección:** límites de frecuencia, tamaño y tiempo para las peticiones, IP denegadas y un límite propio contra HTTP/2 Rapid Reset (CVE-2023-44487).

## Documentación
- **Sitio web:** [turbo.okzgn.com](https://turbo.okzgn.com/es/), [turbo-server.github.io](https://turbo-server.github.io/es/)
- **API y `turbo.config`:** [API_SPECIFICATION.es.md](./API_SPECIFICATION.es.md) ([English](./API_SPECIFICATION.md))
- **Cambios y actualización:** [CHANGELOG.es.md](./CHANGELOG.es.md) ([English](./CHANGELOG.md)). Antes de actualizar, lea "Al actualizar" de cada versión posterior a la suya.
- **Lua y otros workers:** [dx/README.md](./dx/README.md) (en inglés)
- **Pruebas, comprobaciones y publicación:** [TESTING.md](./TESTING.md) (en inglés)
- **Vulnerabilidades:** [SECURITY.md](./SECURITY.md) (en inglés)

## Requisitos
- **Sistema:** Windows 10 o posterior, Linux, o macOS 13 o posterior; x86-64 o ARM64.
- **Recursos:** 1 vCPU y unos 128 MB de RAM (1 GB para compilarlo).
- **Puertos:** 80 y 443, o los de `TURBO_HTTP_ADDR` y `TURBO_HTTPS_ADDR`.
- **Privilegios:** root en Linux, o administrador en Windows, para que cada sitio tenga su usuario. Sin ellos, Turbo sirve los sitios, pero no ejecuta sus scripts salvo que usted lo permita ([usuarios de los sitios](#usuarios-de-los-sitios)).
- **Para compilarlo:** el Go de [`go.mod`](./go.mod), que un Go anterior descarga por sí solo.
- **Para emitir certificados:** los puertos 80 y 443 accesibles desde Internet. [Certbot](https://certbot.eff.org/) solo hace falta para los de un comodín, o para hacerlo a mano. Para ejecutar Turbo no hace falta nada más.

## Instalación

### Desde el Código Fuente
```bash
git clone https://github.com/okzgn/turbo-go.git
cd turbo-go
CGO_ENABLED=0 go build -trimpath -ldflags "-s -w" -o turbo .

# En Linux: el programa, donde solo root pueda cambiarlo, y Turbo en la carpeta de los sitios
sudo install -o root -g root -m 0755 turbo /usr/local/bin/turbo
sudo turbo
```

Arrancado con `sudo`, Turbo mantiene un proceso pequeño como root y responde a las peticiones con el usuario dueño de la carpeta. Sin `sudo`, necesita `sudo setcap cap_net_bind_service=+ep /usr/local/bin/turbo` para abrir los puertos 80 y 443, y no tiene usuarios para los sitios. En macOS, arránquelo sin `sudo`: allí cualquier usuario puede abrir esos puertos.

Para otro sistema, añada `GOOS` (`linux`, `windows`, `darwin`) y `GOARCH` (`amd64`, `arm64`) a la compilación.

En Windows, abra una consola con "Ejecutar como administrador", vaya a la carpeta de los sitios y arranque `turbo.exe` desde ahí. Tenga el programa donde solo los administradores puedan cambiarlo, como `C:\Program Files\Turbo`: el registro avisa si otros pueden. Los puertos no necesitan permisos, pero el firewall necesita una regla de entrada para ellos. Si lo abre desde el Explorador, Turbo usa la carpeta del programa si tiene un `turbo.config`, y si no, `C:\ProgramData\Turbo\sites`. Para un `.exe` con icono, cree un archivo `.syso` a partir de `turbo.windows.manifest` y `turbo.icon.png` con [`rsrc`](https://github.com/akavel/rsrc) y póngalo en el lugar de `turbo_windows_<GOARCH>.syso`, que solo tiene el manifiesto, antes de compilar.

La primera línea que escribe Turbo dice su versión, su commit y su Go: `level=INFO msg=Starting server="OKZGN Turbo" version=v2.7.0 commit=<hash> go=go1.27.5`. Un binario compilado desde el código fuente dice `version=development`.

### Como Servicio de systemd (Linux)
[`deploy/turbo.service`](./deploy/turbo.service) es una unidad de referencia, con su instalación explicada en los comentarios. Turbo arranca como root con solo seis privilegios (capabilities) y responde a las peticiones como el usuario `turbo`, que crea él mismo y no tiene ninguno. Tiene un `/tmp` propio, no llega a otras carpetas personales ni a los dispositivos, y deja sus mensajes en el journal (`journalctl -u turbo`).

- Si una extensión de PHP necesita más de lo que permite la unidad, añádalo con `systemctl edit turbo`.
- Si usa Certbot, instálelo con apt o pip, y no con snap, que no funciona con `NoNewPrivileges`.
- Si saca los sitios de `/home/server`, cambie las rutas de la unidad.

### Como Servicio de Windows
Turbo lo es por sí mismo, sin otros programas. Con `turbo.exe` en `C:\Program Files\Turbo`, en PowerShell como administrador:

```powershell
New-Service -Name Turbo -BinaryPathName '"C:\Program Files\Turbo\turbo.exe"' -StartupType Automatic
Start-Service Turbo
```

- Los sitios están en `C:\ProgramData\Turbo\sites`, salvo que `TURBO_DIR` o un `turbo.config` junto al programa digan otra carpeta.
- Sus mensajes están en el Visor de eventos (Aplicación, origen `OKZGN Turbo`), y Windows lo arranca de nuevo si falla.
- Para quitarlo: `Stop-Service Turbo` y `sc.exe delete Turbo`.

## Primeros Pasos

Abra `http://localhost/admin:` (o `http://<su-dominio>/admin:`) e inicie sesión con el usuario `Turbo` y la contraseña `Admin`. **Cámbielos de inmediato.**

- La contraseña `Admin` solo funciona desde la propia máquina. En un servidor remoto, defina `TURBO_PASSWORD`, o abra un túnel SSH: `ssh -L 8080:localhost:80 <usuario>@<servidor>`, y después `http://localhost:8080/admin:`.
- Una contraseña nueva tiene de 12 a 64 bytes. Si la pierde, quite `PH` de `turbo.config` y reinicie Turbo: vuelve a ser `Admin`.
- Tras 5 inicios de sesión fallidos en 10 minutos, una IP espera de 1 a 15 minutos. Una sesión termina tras 10 minutos sin peticiones, y a las 12 horas como máximo.

Un sitio es una carpeta del directorio de sitios, con el nombre de su host y, dentro, una carpeta `@` con lo que publica: `example.com/@/index.html`. "Add site" la crea, y Turbo también encuentra, en 30 s como máximo, las que se crean a mano; arrancado desde el repositorio, sirve el sitio de ejemplo [`localhost/@/index.html`](./localhost/@/index.html). El sitio `*` (carpeta `#`) sirve las peticiones a cualquier otro host o a una dirección IP.

### Dar al Panel un Host Propio
Por defecto, el panel responde en todos los hosts, así que una página de cualquiera de sus sitios comparte el origen del panel y podría usar la sesión del administrador. En **Where the panel answers** (`PA`), ponga un host que no sirva ningún sitio, como `admin.example.com`, y, si quiere, las redes que pueden llegar a él. Turbo rechaza entonces un sitio en ese host.

Su certificado es [automático](#certificados), como los de los sitios; en **Certificates** puede hacer que lo emita y lo renueve Certbot. También puede poner `fullchain.pem` y `privkey.pem` en la carpeta `turbo.panel` del directorio de sitios, y entonces los renueva usted. Con un certificado, el panel redirige a HTTPS y envía HSTS por un año; sin él, las credenciales viajan sin cifrar.

### Personalizar el Panel
Copie [`server/turbo.dev`](./server/turbo.dev) al directorio de sitios y cambie sus archivos: recargue la página para verlos. Deje ahí solo los que haya cambiado, porque los demás se sirven desde el binario. Para cambiar los colores, por ejemplo, basta con `turbo.dev/admin/css/tokens.css`.

Si pone ahí una página propia (`#.html`), Turbo la envía tal como está, solo con `frame-ancestors 'none'`: dele una `Content-Security-Policy` en su `<head>`. [Cómo está hecho el panel](./server/PANEL.md) (en inglés).

## Configuración

Turbo guarda sus ajustes en `turbo.config`, un archivo JSON del directorio de sitios que escribe "Save configuration" ([ejemplo](./server/testdata/config/v2-example.json), [formato](./API_SPECIFICATION.es.md)).

### Variables de Entorno

| Variable | Uso |
|---|---|
| `TURBO_USER`, `TURBO_PASSWORD` | Credenciales del panel, por encima de las de la configuración. Como máximo, 24 y 64 bytes; Turbo no arranca si están definidas pero vacías. |
| `TURBO_DIR` | Directorio de sitios (por defecto, el directorio de trabajo). |
| `TURBO_HTTP_ADDR`, `TURBO_HTTPS_ADDR` | Direcciones en las que escucha: `host:puerto`, `:puerto` o solo el puerto (`:80` y `:443` por defecto). |
| `TURBO_ACME_CA` | Dirección del directorio de otra autoridad para los certificados automáticos, como la de pruebas de Let's Encrypt (`https://acme-staging-v02.api.letsencrypt.org/directory`), cuyos certificados no acepta ningún navegador. Una que pida una cuenta externa (EAB) no sirve. Para dejar de usarla, borre también la carpeta [`_auto`](./API_SPECIFICATION.es.md#86-detalle-operativo-certificados-automáticos-cfgac-cfgm-cfgpm-cfgn-cfgpn), con Turbo parado. |
| `TURBO_SCRIPTS_WITHOUT_ISOLATION` | Con `1`, los scripts se ejecutan también donde los sitios no pueden tener [usuarios propios](#usuarios-de-los-sitios). |
| `STATE_DIRECTORY` | Carpeta de los datos de Turbo: la lista de esos usuarios y sus carpetas personales (`/var/lib/turbo` o `C:\ProgramData\Turbo`). Dos Turbos en una máquina necesitan una cada uno. |

Certbot y los programas que ejecuta no las reciben.

### Editar `turbo.config` a Mano
Turbo lo lee cada 30 s y lo aplica entero: lo que ya no está en el archivo deja de aplicarse, y también los cambios del panel que no se guardaron.

- Un sitio que se quita del archivo y cuya carpeta sigue ahí se sigue sirviendo, con los valores por defecto y **sus scripts como texto**. Saque también su carpeta.
- Una entrada que no se puede usar se descarta, y el registro dice por qué. Un ajuste fuera de su rango toma su valor por defecto.
- Un archivo que no es válido impide que Turbo arranque, con la línea del error en `stderr`; si Turbo está en marcha, conserva la configuración en uso. No es válido si no es un objeto JSON, repite una clave, nombra un sitio con mayúsculas, escribe una lista de un sitio fuera de su sección `""` o tiene un `PA`, `U` o `PH` incorrecto: aplicado a medias, podría abrir el panel o servir scripts como texto.
- Las copias `turbo.config*.bak` están junto a él.

### Directorio de Sitios
`M`, en `turbo.config` o en el panel, cambia el directorio de sitios. Puede ser relativo al directorio de trabajo o usar `{TURBO_CURRENT_DIR}`.

- Si el directorio nuevo tiene un `turbo.config`, se aplica entero. Si no, se quedan los ajustes en uso, que se escriben allí la próxima vez que se guarde.
- Después de guardar, el `turbo.config` del directorio inicial solo apunta al nuevo, y queda una copia de lo que tenía. Turbo sigue dos directorios como máximo.
- Si apunta a un directorio que no existe, que no tiene un `turbo.config` utilizable o que lleva de vuelta, Turbo no arranca: así, un disco sin montar nunca da un servidor con los valores por defecto.

## Sitios

- **Una carpeta que desaparece** (un despliegue, un disco que no está) deja su sitio fuera de servicio: 503 hasta que Turbo lo nota, en 30 s como máximo, y 404 después. El sitio vuelve con sus ajustes cuando vuelve la carpeta. Para olvidarlos, use **Sites without their folder** en el panel.
- **Un archivo que no se puede leer** (permisos, un disco de red que falla) responde 503, no 404, y el registro dice cuál y por qué. El usuario de Turbo también tiene que poder listar las carpetas de un sitio: `0755` o `0750`, no `0711`.
- **Los nombres van en minúsculas.** Una carpeta de sitio con mayúsculas no se sirve.
- **`/index.html`** redirige a su carpeta, y una carpeta pedida sin su `/` final, a la misma ruta con ella.
- **Archivos grandes:** `WT` (10 s) limita una respuesta entera. Para descargas grandes, ponga `WFT` ("File write"), y para subidas grandes, aumente `RT` ("Total request read", 5 s).
- **Archivos precomprimidos:** si se activan en un sitio, Turbo sirve el `.br` o `.gz` que está junto a cada archivo, sin comparar fechas: cada despliegue tiene que volver a crearlos.

## Usuarios de los Sitios

En Linux como root, y en Windows como administrador, Turbo da a cada sitio un usuario del sistema (`tb-` y 16 caracteres), y ejecuta con él sus scripts. No hay nada que activar.

- **Qué puede hacer un script:** leer su propio sitio, y escribir en su carpeta temporal y en las carpetas que usted elija en **Writable folders**, como `wp-content/uploads` (`/` es el sitio entero). No puede leer otros sitios, `turbo.config`, las claves de los certificados ni el entorno de Turbo, ni entrar en el panel con la contraseña por defecto.
- **Los subdominios** usan el usuario de su sitio, así que se pueden leer entre ellos. Para separar uno, dele un usuario en **User**.
- **Para usar la cuenta fuera de Turbo** (`su`, `runas`), póngale una contraseña en **Password of the user** (**Scripts**, en el sitio). En Linux también podrá entrar por SSH, si el servidor acepta contraseñas: `DenyUsers tb-*` en `sshd_config` lo impide.
- **Archivos copiados a mano** en Linux: `sudo chown -R turbo:turbo <directorio de sitios>`, o el usuario que sea su dueño. Turbo vuelve a poner los permisos de cada sitio en 30 s como máximo o, si antes se pide un script, al momento: ese recibe 503.
- **Los programas de los scripts** (`php-cgi`, `dx-lua`) tienen que estar en carpetas por las que cualquier usuario pueda pasar. Si una no lo permite, el panel o el registro dicen cuál es y la orden que lo arregla.
- **Sin privilegios,** en macOS, o en un disco sin permisos (FAT, algunas carpetas de red; en Windows, todas), los sitios no tienen usuarios: los scripts responden 500, y el registro y el panel dicen por qué. `TURBO_SCRIPTS_WITHOUT_ISOLATION=1` los ejecuta con el usuario que arrancó Turbo, que puede cambiar `turbo.config` y todos los sitios: solo para una máquina que use usted nada más. En macOS como root no se ejecutan nunca.
- **No limita** la red, la memoria, el procesador ni el disco que usa un script, y `/tmp` es común: lo que un script deje ahí abierto a todos, lo pueden leer los demás.

## Scripts

- **PHP:** añada un preprocesador para `php` con la ruta de `php-cgi`. `cgi.force_redirect` puede seguir activado. Deje `max_input_vars` en 1000 o más. En `php.ini`, `session.save_path = "${TMPDIR}"` (`"${TEMP}"` en Windows) separa las sesiones de cada sitio; Turbo borra lo que lleve ahí 30 días sin cambiar.
- **Lua:** compile `dx-lua` ([dx/README.md](./dx/README.md)), instálelo en una carpeta que solo root o un administrador puedan cambiar y añada un preprocesador para `lua` en modo **DX** con su ruta. Un script devuelve su respuesta (`return "<h1>Hola</h1>"`) y no puede llegar a los archivos, la red ni el sistema ([guía](./dx/dx-lua/README.md)). Las versiones publicadas no lo incluyen: compílelo de nuevo cuando una de ellas cambie `dx/`.
- **Otros programas** se ejecutan como `php-cgi`: sin argumentos, en la carpeta del programa y con el script en `SCRIPT_FILENAME`. Los intérpretes que reciben el script como argumento (`python3`, `perl`) necesitan un programa que los envuelva (wrapper).
- **Lo que recibe un CGI:** no le llegan las cabeceras con `_` en su nombre, y el cuerpo llega entero, con su `CONTENT_LENGTH`. Tras una reescritura, `QUERY_STRING` tiene al final los parámetros del destino.

## Proxies

**Add proxy**, en un sitio o un subdominio, pide un endpoint (`/api/`) y su backend (`http://127.0.0.1:3000`): Turbo le pide lo que hay bajo esa ruta y responde con lo que da. El visitante no lo ve. [Todo el detalle](./API_SPECIFICATION.es.md#proxies).

- **La ruta** llega entera (`/api/users`). Para quitarle el endpoint (`/users`), termine el backend en `/{REWRITE_COMPLEMENT}`.
- **El sitio entero:** el endpoint `/`. Con una reescritura propia, una ruta vuelve a los archivos del sitio: `/static/` → `/static/{REWRITE_COMPLEMENT}`.
- **El `Host`** es el del visitante si el backend está escrito por su IP, `localhost` o un nombre sin puntos, y el suyo si es un dominio.
- **Cierre a la red el puerto del backend**, o haga que solo escuche en `127.0.0.1`: sin Turbo delante, nadie limita quién entra.
- **Tiene que hablar HTTP en un puerto:** un archivo de socket (`unix:`) o un FastCGI (`php-fpm`) no pueden ser un backend.

## Certificados

El certificado de un sitio es automático o manual. **Certificates** lo elige para todos y para el panel; **HTTPS**, en cada sitio, para ese.

**Automático:** Turbo se lo pide a Let's Encrypt y lo renueva, cuando usted acepta sus condiciones en **Certificates**, para todos los sitios o solo para los que elija. Hasta entonces no se pide nada.

- Necesita los puertos 80 y 443 accesibles desde Internet, y el nombre en el DNS. Un nombre que falla no detiene a los demás: **See why**, en el **HTTPS** de su sitio, dice por qué y cuándo se intenta otra vez.
- Un dominio comparte certificado con sus subdominios y alias, hasta 100 nombres en cada uno. Son públicos, en los registros de certificados.
- No redirige a HTTPS: lo hace **Send visitors to HTTPS**, en cada sitio.
- Un certificado válido en la carpeta de un sitio se sigue usando hasta que le toca renovarse.
- Los comodines, y los sitios con un adaptador DNS de Certbot, siguen siendo manuales.

**Manual:** Turbo usa los `fullchain.pem` y `privkey.pem` de la carpeta de cada sitio, emitidos por Certbot desde el panel o puestos ahí a mano, y los vuelve a leer en los 30 s siguientes a un cambio.

- Cada día revisa los que emitió, y los renueva desde 30 días antes de que caduquen. Los puestos a mano los renueva usted.
- Lo que falla está en el registro, junto con lo que caduca pronto: `journalctl -u turbo | grep -iE 'level=(WARN|ERROR).*certificate'`.
- **Delete**, en el **HTTPS** de un sitio, borra los dos archivos y pregunta si debe dejar de usarse también el certificado.

## Registros

Los mensajes van a `stdout`, o al journal con systemd; los errores frecuentes del mismo tipo se agrupan, en una línea por minuto. Para registrar más, cree estos archivos en el directorio de sitios, y bórrelos para dejar de hacerlo (tarda hasta 30 s):

- **`turbo.visits`:** cada petición, con su IP, hora, método, host y URL entera. Trátelo como un archivo sensible, y rótelo. Un cliente de la API debe enviar las contraseñas en el cuerpo, nunca en la URL, o acaban aquí.
- **`turbo.denials`:** las IP bloqueadas por los límites y por los inicios de sesión fallidos.

Los errores de los scripts van a los mensajes de Turbo, con las líneas cortadas a 4 KiB. Para conservar todos los de PHP, configure su `error_log`.

## Limitaciones Conocidas

- **Detrás de un proxy**, todos los clientes tienen la dirección del proxy: los límites, las IP denegadas, los registros y los inicios de sesión fallidos cuentan para todos juntos. El proxy debe enviar `X-Forwarded-For`, `Forwarded` o `X-Real-IP`: si no lo hace y está en la misma máquina, sus clientes pasan por locales, que pueden usar la contraseña por defecto.
- **Un proxy inverso** habla HTTP/1.1 con su backend, prueba solo el que tiene, sin repartir las peticiones entre varios ni guardar copias de las respuestas, y no cambia las rutas de las páginas ni de las cookies: un programa que está bajo `/app/` tiene que saberlo.
- **En Windows sin ser administrador**, `turbo.config` y las claves de los certificados reciben los permisos de su carpeta: limite quién puede leerla. En cualquier caso, las subidas y los borrados esperan hasta 10 s a los archivos en uso del sitio, y después se rechazan.
- **Los volúmenes de Windows montados en Linux** se reconocen, y sus nombres especiales se rechazan, pero no sus nombres cortos 8.3 en una reescritura: deje lo privado fuera de `@` en lugar de cerrarlo con una reescritura.
- **La `@` de un sitio puede ser un enlace simbólico**, así que quien puede escribir en la carpeta de un sitio puede publicar todo lo que Turbo puede leer. En Windows como administrador, un sitio así se sirve sin scripts.
- **Las páginas de error** no ejecutan scripts ni cargan estilos, fuentes o imágenes de fuera.
- **Un CGI termina cuando su cliente se va**, o cuando se le acaba el tiempo (`WT`). Uno que abre una sesión propia (`setsid`) escapa, salvo con la unidad de referencia y en Windows.
- **Lo que escribe un script** empieza a enviarse cuando hace una pausa de 100 ms, y desde entonces sale al momento. Su cuerpo no puede ser más largo que su `Content-Length`. Un 204, un 304 o una redirección no se envían hasta que termina el script.
- **Los cuerpos y las salidas de los scripts** esperan en memoria y después en archivos temporales, hasta 1 GiB para los cuerpos y 1 GiB para las salidas, y un cliente puede ocupar una cuarta parte de cada uno. Pasado ese límite, una petición con cuerpo recibe 503, y un CGI espera a su cliente.
- **Un worker del modo dx** lo comparten los sitios que tienen el mismo usuario y nombran su programa, atiende una petición cada vez y guarda su cuerpo en memoria (8 MiB como máximo en `dx-lua`).
- **Las cabeceras de un sitio** sustituyen a las del mismo nombre de sus scripts, incluidas `Set-Cookie` y `Vary`.
- **Un alias** no puede ser un host bajo el dominio de un sitio.
- **HTTP/2:** un cliente tiene 1 s para iniciar su conexión, lo que puede no bastar en una red muy lenta.
- **Sin probar:** hardware ARM64 (solo con emulación), macOS a mano (sus pruebas pasan), Alpine, Amazon Linux y navegadores antiguos.

## Versión Comercial

La licencia comercial añade límites de frecuencia y enrutamiento más inteligentes. Contacto: https://okzgn.com/#contact o https://okzgn.github.io/#contact

## Contribuir

- **Errores:** abra un issue con los pasos, lo que esperaba y lo que ocurrió, su sistema y la primera línea que escribe Turbo. Quite las contraseñas y otros datos sensibles de lo que adjunte.
- **Ideas:** abra un issue con su caso de uso.
- **Vulnerabilidades:** nunca en un issue. Vea [SECURITY.md](./SECURITY.md).

## Licencia

Turbo tiene doble licencia:

- **Código abierto:** [GNU AGPL v3](./LICENSE). Si modifica Turbo y lo ofrece como servicio a través de una red, debe publicar sus cambios bajo la misma licencia.
- **Comercial:** para proyectos propietarios, con los contactos de arriba.

Componentes de terceros: la tipografía del panel es Karla, Copyright (c) 2011-2012 Jonathan Pinhorn (jonpinhorn.typedesign@gmail.com), con Nombres de Fuente Reservados 'Karla', bajo la [SIL Open Font License 1.1](./LICENSE.Karla.txt). `customNetHttp` es el `net/http` de Go con [los parches de Turbo](./customNetHttp/PATCHES.md), bajo la licencia BSD de 3 cláusulas ([LICENCE](./customNetHttp/LICENCE), [PATENTS](./customNetHttp/PATENTS), [NOTICE](./customNetHttp/NOTICE)). Los certificados automáticos usan [acmez](https://github.com/mholt/acmez), de Matthew Holt, bajo la licencia Apache 2.0, y los módulos `crypto`, `net` y `text` de [golang.org/x](https://pkg.go.dev/golang.org/x), bajo la licencia BSD de 3 cláusulas.

Copyright (C) 2026 [OKZGN](https://okzgn.com)
