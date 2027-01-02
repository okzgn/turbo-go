# Turbo - API, Especificación Técnica

*In English: [API_SPECIFICATION.md](./API_SPECIFICATION.md).*

Las acciones que administran Turbo, para los programas que hablan con su panel, y el formato de [`turbo.config`](#el-archivo-turboconfig), para quien lo edita.

## 1. Arquitectura General y Protocolo de Comunicación

Cada acción es un `POST` a `/admin:inside:<acción>` con sus parámetros en un formulario. La respuesta es un texto o, en las consultas ([§4]), JSON.

### 1.1. Rutas de Acceso Principales (Base URLs)

| Ruta | Uso |
|---|---|
| `POST /admin:` | Inicia sesión ([§3.1]). Un `GET` sirve la página de login |
| `POST /admin:inside:<acción>` | Ejecuta una acción. Un `GET` de `/admin:inside:` sirve la página del panel; un `POST` sin acción recibe 400 |
| `POST /admin:signout:` | Cierra la sesión ([§3.2]) |

```bash
curl http://localhost/admin: --data-urlencode "u=$NAME" --data-urlencode "p=$PASSWORD"             # ok<token>
curl http://localhost/admin:inside:addSite -H "ok: $TOKEN" --data-urlencode "s=example.com"        # Site added
```

### 1.2. Cabeceras y Seguridad

**Los parámetros** (`s`, `d`, `a`, `b`…) van en un cuerpo `application/x-www-form-urlencoded`. También se leen de la URL, pero `turbo.visits` registra las URL enteras: nunca envíe ahí una contraseña. `hardUpload` tiene sus propias reglas ([§9]).

**La sesión** llega en una cookie o en una cabecera:

| Cómo | Reglas |
|---|---|
| Cookie `turbo_session` (HTTP) o `__Host-turbo_session` (HTTPS, con `Secure`), las dos con `Path=/; HttpOnly; SameSite=Strict` | La petición debe venir del propio origen del panel: `Sec-Fetch-Site: same-origin` o `none` o, sin esa cabecera, un `Origin` igual a `<esquema>://<Host>`. Si no, 403. La cookie de HTTP no es una sesión por HTTPS |
| Cabecera `ok: <token>` | Para clientes de la API. No necesita `Origin` y sirve por HTTP y por HTTPS |

El token nunca se lee de la URL.

- **Dura** 600 segundos sin peticiones, y 12 horas como máximo. Solo sirve desde la dirección IP que inició la sesión. La renueva toda petición a `/admin:inside:`, salvo las que un navegador envía desde otro origen. Una subida la renueva mientras llega y se escribe.
- **La sustituyen** `setU`, `setP`, `closeSessions` y un `setM` cuyo `turbo.config` trae otras credenciales. Cierran todas las sesiones y abren una nueva para el cliente que lo pidió: su respuesta fija la cookie nueva y, si la sesión llegó en la cabecera `ok`, lleva el token nuevo en una cabecera `ok`. Una recarga de `turbo.config` que cambia las credenciales las cierra todas.
- **Sin una sesión válida**, la respuesta es la redirección de [§3.2] con la cabecera `X-Turbo-Login: required`. Mire esa cabecera, y no el cuerpo.
- La sesión se comprueba otra vez cuando ha llegado el cuerpo y cuando se aplica la acción. Si se cerró entretanto, no se aplica nada y la respuesta es la misma.

**La contraseña actual** la piden además las acciones que borran, que abren o cierran algo a los visitantes o que pueden ejecutar código en una página de un sitio:

| Parámetro | Acciones |
|---|---|
| `c` | `addMIME`, `addHeader`, `addPreprocessor`, y `addRewrite` si su destino es `http://…`, `https://…`, un proxy o una expresión, o su origen está [en el endpoint de un proxy](#proxies) |
| `b` | Todos los `set<CLAVE>`, `closeSessions`, `delSite`, `delMIME`, `delHeader`, `delPreprocessor`, `addDenied`, `addHttpCodeResponse`, `delHttpCodeResponse`, `addCharsReplace`, `delCharsReplace`, `hardUpload`, `cfgU`, `cfgK`, `cfgD`, `cfgAC`; `cfgC`, `cfgPC` y `cfgS` con `a=0` |
| `b`, en algunos casos | `cfgE` que quita un e-mail guardado; `cfgA`, `cfgC` y `cfgPC` con otro adaptador que el guardado; `cfgM` y `cfgPM` con un `a` distinto de `auto`; `delRewrite` de un proxy, o [en su endpoint](#proxies) |

A las demás les basta la sesión.

| Contraseña | Respuesta |
|---|---|
| Falta | 400 `"Missing data: the current password (b)"`, o `(c)`; en `set<CLAVE>`, `"Missing data"` |
| Errónea | 400 `"Wrong current password"` |
| Errónea por quinta vez en la sesión | 400 `"Wrong current password: 5 in this session, which is closed. Sign in again"`, con `X-Turbo-Login: required`. Una correcta vuelve a empezar la cuenta |
| Una más mientras se comprueban cinco de la sesión | 429 con `Retry-After: 2` |
| Sin comprobar en 2 segundos (servidor ocupado) | 503 con `Retry-After: 2` |

**Dónde responde el panel.** `PA` ([§5]) limita `/admin:` a unos hosts, a unas redes o a ambos. Una petición que no lo cumple recibe 404.

| `PA` | El panel responde cuando |
|---|---|
| Vacío (por defecto) | Siempre, así que comparte el origen de todos los sitios: una página de un sitio podría usar la sesión del administrador. Dele un host propio, que no sirva ningún sitio |
| Hosts | El `Host` de la petición es uno de ellos. Esa cabecera la elige el cliente: esto separa los orígenes, pero no limita quién llega al panel |
| Redes (CIDR) | La IP del cliente está en una de ellas, y el `Host` es una dirección IP o `localhost`. Un nombre se rechaza, porque podría ser el de una página que resuelve a Turbo (DNS rebinding) |
| Ambos | El `Host` es uno de los hosts y la IP está en una de las redes |

Ningún sitio puede servir un host del panel (con redes solas, las direcciones IP y `localhost`, así que un sitio `*` o `localhost` o un alias `localhost`). Un `PA`, un sitio, subdominio o alias nuevo o un borrado que llevara a eso recibe 400 con el motivo. Uno que trae `turbo.config` o una carpeta se conserva, con un aviso en el registro, y también uno que ya estaba cuando se pone un `PA` de redes solas.

**Cabeceras de las respuestas** bajo `/admin:`:

| Cabecera | Valor |
|---|---|
| `Content-Type` | `text/plain; charset=utf-8` o, para JSON, `application/json; charset=utf-8` |
| `X-Frame-Options` | `DENY` |
| `Cache-Control` | `no-store` |
| `X-Content-Type-Options` | `nosniff` |
| `Referrer-Policy` | `no-referrer` |
| `Content-Security-Policy` | De las páginas del panel: solo su propio script y su propio estilo, por sus hashes, y los archivos del panel. De una página propia (`#.html`) de `turbo.dev/`: `frame-ancestors 'none'`. De todo lo demás: `default-src 'none'; style-src 'unsafe-inline'; img-src data:; base-uri 'none'; form-action 'none'; frame-ancestors 'none'` |
| `Strict-Transport-Security` | Solo por HTTPS: `max-age=31536000` en un host de `PA` con certificado, y `max-age=0` en un host del panel que ya no cubre ningún certificado |

---

## 2. Convenciones de Codificación de Datos y Reemplazo de Caracteres

Algunos caracteres viajan reemplazados en las rutas y los valores de los recursos de un sitio.

### 2.1. Sustituciones Inmutables (Fijas)

| Carácter | Se envía |
|---|---|
| `;` | `-.-` |
| `#` | `-,-` |
| `&` | `-_-` |

- **Dónde se deshacen:** en `a` y `b` de `addRewrite`, `addMIME` y `addHeader`, y en `a` de `addIndex`, `addAlias`, `delRewrite`, `delMIME`, `delHeader`, `delIndex` y `delAlias`. Todos los demás parámetros, también `s`, `d` y las contraseñas, se toman tal como llegan.
- No se pueden cambiar ni borrar. `addCharsReplace` añade otras ([§7.3]).
- Se deshacen de una pasada, primero los tokens más largos. `turbo.config` guarda los textos ya decodificados.
- Un carácter reemplazado junto al principio o al final de un token se puede leer como otro: `-,#` y `#,-` se envían los dos como `-,-,-`, que se lee como `#,-`. Deshaga los reemplazos de lo que va a enviar y compárelo con el original.

### 2.2. Caracteres no admitidos

Un parámetro con caracteres de control (bytes por debajo de `0x20`, y `0x7f`) recibe 400 `"Control characters not allowed"`, y uno con UTF-8 inválido, `"Invalid UTF-8 text"`. Los tabuladores y los saltos de línea se admiten en la plantilla de `addHttpCodeResponse` ([§7.2]) y en una expresión ([§6.3]).

---

## 3. API de Autenticación y Control de Sesión

Mientras HTTPS está abierto, una petición al panel por HTTP, en un host que cubre un certificado, se redirige a HTTPS: 301 para `GET` y `HEAD`, y 308 para el resto, que conserva el método y el cuerpo.

### 3.1. Iniciar Sesión (Login)

`POST /admin:`, con un cuerpo `application/x-www-form-urlencoded` o `multipart/form-data` de 4 KiB como máximo. Sus parámetros solo se leen del cuerpo: `u`, el usuario, y `p`, la contraseña.

| Código | Cuerpo | Cuándo |
|---|---|---|
| 200 | `ok<token>` | Credenciales correctas. El token tiene 64 caracteres hexadecimales, y se fija además la cookie de sesión. Un navegador (una petición con `Sec-Fetch-Site` u `Origin`) recibe `ok` a secas |
| 400 | | Falta `u` o `p`, o el cuerpo está mal formado |
| 403 | Vacío | Credenciales erróneas |
| 403 | Un mensaje | La contraseña por defecto desde otra máquina, con `X-Turbo-Login: local-only` |
| 403 | | Un navegador dice que el login viene de otro origen (como con la cookie, [§1.2]). No cuenta como fallo |
| 413 | | El cuerpo pasa de 4 KiB |
| 429 | | Demasiados fallos. `Retry-After` lleva los segundos |
| 503 | | La contraseña no se pudo comprobar en 2 segundos: hay demasiadas comprobaciones. `Retry-After: 2` |

**La contraseña por defecto**, `Admin` (usuario `Turbo`), solo inicia sesión desde la propia máquina: desde una dirección de loopback, a un `Host` que es `localhost`, una dirección de loopback o un host de `PA`, y sin una cabecera de un proxy (`Forwarded`, `X-Forwarded-For`, `X-Forwarded-Host`, `X-Forwarded-Proto`, `X-Real-IP`, `Via`, `CF-Connecting-IP`, `True-Client-IP`). Un script de un sitio con usuario propio tampoco puede usarla ([§8.5]). Sirve un túnel SSH al puerto 80. O ponga `TURBO_PASSWORD`.

**Los logins fallidos** se cuentan durante 10 minutos. El límite bloquea todos los logins, también con la contraseña correcta, durante 1 minuto, y después 2, 4, 8 y 15 como máximo:

| A quién se cuenta | Fallos |
|---|---|
| Una dirección IPv4 o un /64 IPv6 | 5 |
| Un /48 IPv6 | 20, entre todos sus /64 |
| Todos los clientes nuevos juntos, cuando ya se cuentan 100 000 (`*`) | 20 |

- También cuentan los logins que se están comprobando: los que pasan del límite reciben 429 con `Retry-After: 2`.
- Un login correcto pone a cero la cuenta de su cliente (no la de su /48) y le da confianza durante 12 horas: la cuenta de su /48 ya no lo detiene, y una de las comprobaciones simultáneas de contraseñas se reserva para los clientes de confianza y las sesiones abiertas.
- Detrás de un proxy o de un NAT compartido, todos tienen la misma dirección, y por tanto la misma cuenta.

### 3.2. Cerrar Sesión (Logout)

`POST /admin:signout:`, con la cookie (desde el propio origen del panel; si no, 403) o la cabecera `ok`. Cierra solo esta sesión y caduca su cookie. Un `GET` no cierra la sesión. La respuesta es 200 con:

```html
<meta http-equiv='refresh' content='0; URL=/admin:'/>
```

### 3.3. Cerrar Todas las Sesiones

`POST /admin:inside:closeSessions`, con la contraseña actual en `b`. Cierra todas las sesiones, también la que lo pide, y abre una nueva para ella ([§1.2]). Respuesta: 200 `"Every session closed: this one goes on with a new token"`.

---

## 4. API de Consulta y Obtención de Estado (Data Retrieval)

Devuelven la configuración en uso como JSON, y les basta la sesión.

### 4.1. Obtener Estado Global del Servidor

`POST /admin:inside:sites`, sin parámetros:

```json
{
  "site1.com": { "!": { "S": "1", "C": "1", "R": "0", "W": "0", "E": "admin%40site1.com", "A": "", "Z": "0",
                        "D": "", "U": "tb-3f9a1c7e5b2d4a60", "UI": "", "UK": "0" } },
  "~": { "old-site.com": ["", "www"] },
  "_": { ";": { "f": "-.-" }, "#": { "f": "-,-" }, "&": { "f": "-_-" } },
  "@": { "192.168.1.50": "1798761600" },
  "#": { "0": { "f": "OKZGN Turbo\\n{TURBO_RESPONSE_CODE}" }, "404": "Page not found: {TURBO_RESPONSE_CODE}" },
  ".": { "M": "/home/server/", "PA": "", "RT": "5s", "RHT": "1s", "WT": "10s", "WFT": "0s", "IT": "2s",
         "MUB": "1000", "MHB": "5000", "MBB": "1048576", "CIL": "10000", "CIS": "1000", "CII": "100",
         "CGL": "0", "CGP": "0", "BT": "1m0s", "BR": "1024", "PCC": false, "ISO": "1", "DEF": "0" }
}
```

| Clave | Contenido |
|---|---|
| Un sitio | Sus ajustes, en `!` ([§4.2]); `{}` en un dominio que solo tiene subdominios |
| `~` | Los sitios cuya carpeta no está, y sus subdominios en el mismo caso (`""` es el propio sitio). Turbo conserva sus ajustes hasta que vuelve la carpeta o `delSite` los olvida ([§6.2]) |
| `_` | Reemplazos de caracteres ([§7.3]) |
| `@` | IP denegadas, con la fecha UNIX hasta la que lo están ([§7.1]) |
| `#` | Plantillas de las páginas de error ([§7.2]) |
| `.` | Ajustes globales ([§5]), sin las credenciales. `PCC` es el estado del certificado del panel; `PCE` y `PCA`, su e-mail y su adaptador, llegan cuando están puestos ([§8.2]). `CAA`, `CAH`, `CAU`, `PMM`, `PMS` y `PMU` son de los certificados automáticos ([§8.6]). `ISO` es `1` si los scripts de cada sitio se ejecutan con un usuario propio ([§8.5]) y, si no, el aviso que dice por qué. `DEF` es `1` mientras el panel tenga la contraseña por defecto |

Una entrada que no se puede borrar llega como `{"f": <valor>}`.

### 4.2. Obtener Lista de Subdominios de un Sitio

`POST /admin:inside:subdomains`, con el sitio en `s`. La clave `""` es el propio sitio, con sus alias en `&`. Si el sitio no existe, 400 `"Site not found"`.

```json
{
  "": { "&": { "example.org": "" },
        "!": { "S": "1", "C": "1", "R": "0", "W": "1", "E": "contact%40example.com", "A": "", "Z": "0",
               "D": "uploads%2Cdata%2Fcache", "U": "tb-example", "UI": "", "UK": "1",
               "MM": "auto", "MS": "active", "MU": "2027-04-01", "MH": "1" } },
  "api": { "!": { "S": "1", "C": "1", "R": "0", "W": "0", "E": "api%40example.com", "A": "dns-route53", "Z": "0",
                  "D": "", "U": "tb-example", "UI": "example.com", "UK": "1",
                  "MM": "manual", "MS": "", "MU": "", "MH": "0" } },
  "*.dev": { "!": { "S": "0", "C": "0", "R": "0", "W": "0", "E": "", "A": "", "Z": "0",
                    "D": "", "U": "tb-dev", "UI": "", "UK": "0",
                    "MM": "manual", "MS": "", "MU": "", "MH": "0" } }
}
```

| `!` | Ajuste | Valor | Lo cambia |
|---|---|---|---|
| `S` | HTTPS | `1` o `0` | `cfgS` |
| `C` | Certificado | `1` si el de la carpeta del sitio se puede cargar y aún no le toca renovarse ([§8.1]), `0` si no, o el error del último intento de Certbot, codificado para URL | `cfgC` |
| `R` | Redirigir `www.<sitio>` a `<sitio>` | `1` o `0` | `cfgR` |
| `W` | Redirigir `<sitio>` a `www.<sitio>` | `1` o `0` | `cfgW` |
| `E` | E-mail para Certbot | Codificado para URL (`%40` por `@`) | `cfgE` |
| `A` | Adaptador de Certbot | `dns-<proveedor>`, o vacío para webroot | `cfgA` |
| `Z` | Archivos precomprimidos | `1` o `0` | `cfgZ` |
| `D` | Carpetas en las que los scripts pueden escribir | Entre comas, codificadas para URL; `/` es toda la `@` | `cfgD` |
| `U` | Usuario que ejecuta los scripts | Su nombre, codificado para URL. Vacío, no lo hay o todavía se está creando | `cfgU` |
| `UI` | De qué sitio es ese usuario | Vacío si es propio; si no, el sitio, codificado para URL | `cfgU` |
| `UK` | Si se puede usar con una contraseña | `1` o `0` | `cfgK` |
| `M` | Modo elegido para su certificado | `auto` o `manual`. Sin uno, no está | `cfgM` |
| `MM` | Modo que tiene su certificado | `auto` o `manual` ([§8.6]) | `cfgM`, `cfgAC` |
| `MS`, `MU` | Estado de su certificado automático, y su fecha | Véase [§8.6] | |
| `MH` | Si su propio nombre tiene HTTPS en el modo automático, pase lo que pase con sus alias | `1` o `0` | |

`U`, `UI`, `UK`, `MM`, `MS`, `MU` y `MH` solo están en las consultas, no en `turbo.config`.

### 4.3. Obtener Datos Detallados de un Subdominio

`POST /admin:inside:subdomainData`, con el sitio en `s` y el subdominio en `d` (vacío para el propio sitio). Si no existe, 400 `"Subdomain not found"`.

```json
{
  "=": { "/old-path": "/new-path" },
  "$": { "png": "image/png" },
  ".": { "Cache-Control": "max-age=3600" },
  "?": { "php": "/usr/bin/php-cgi" },
  "-": { "index.html": "1", "index.php": "2" },
  "&": { "alias.com": "" },
  "!": { "S": "1", "C": "1", "R": "0", "W": "0", "E": "", "A": "", "Z": "0", "D": "uploads", "U": "tb-example", "UI": "", "UK": "0" }
}
```

| Clave | Contenido |
|---|---|
| `=` | Reescrituras y [proxies](#proxies): origen y destino |
| `$` | Tipos MIME, por extensión |
| `.` | Cabeceras |
| `?` | Preprocesadores, por extensión |
| `-` | Índices, con su posición: el orden en que se prueban |
| `&` | Alias |
| `!` | Ajustes ([§4.2]) |

---

## 5. API de Configuración General (`set<CLAVE>`)

`POST /admin:inside:set<CLAVE>`, siempre con el valor en `a` y la contraseña actual en `b`. Un cambio se aplica al momento, pero solo en memoria: `setC` lo guarda en `turbo.config`. Un valor igual al que está en uso recibe 400 (`"Value unchanged"`, `"User unchanged"`, `"Password unchanged"`, `"Sites directory unchanged"`), y uno que no es un número o un tiempo, o que está fuera de su rango, 400 con el motivo.

| Endpoint | `a` | Qué hace |
|---|---|---|
| `setU` | De 1 a 24 bytes | Cambia el usuario, y sustituye las sesiones ([§1.2]) |
| `setP` | De 12 a 64 bytes; si no, `"The password must have 12 to 64 bytes"` | Cambia la contraseña, y sustituye las sesiones. Una más corta que ya está en uso sigue valiendo |
| `setPA` | Hosts y redes CIDR entre comas, 32 y 1024 bytes como máximo; vacío o `*` a secas para no poner ninguna restricción | [Dónde responde el panel](#12-cabeceras-y-seguridad). Una dirección IP sin `/` es un host (`[::1]` o `::1`): use `/32` o `/128` para limitar la del cliente. Se rechazan los comodines y un valor que deje fuera a la propia petición que lo pone. Respuestas: `"Panel hosts and networks saved"`, `"Panel reachable from any host"`; 400 `"The panel host <host> serves the site <sitio>: …"` |
| `setM` | Un directorio | [Cambia el directorio de sitios](#el-directorio-de-sitios-setm) |
| `setC` | Cualquier cosa, u `overwrite` | [Guarda la configuración](#guardar-setc) |

Una letra como `ñ` cuenta 2 bytes. Si está puesta `TURBO_USER` o `TURBO_PASSWORD`, `setU` o `setP` recibe 400: cambie la variable y reinicie Turbo.

| Endpoint | Por defecto | Rango | Qué limita |
|---|---|---|---|
| `setMUB` | 1000 | De 40 a 10 240 bytes | La URI. Una más larga recibe 414 |
| `setMHB` | 5000 | De 600 a 20 480 bytes | Las cabeceras, con la URI. Si lo pasan, o son más de 500, 431 |
| `setMBB` | 1048576 | De 1 a 104 857 600 bytes (`setMBB`, desde 1024) | El cuerpo, también el de una subida ([§9]). Uno mayor recibe 413 |
| `setCIL` | 10000 | De 1000 a 800 000 ms | Las [peticiones de cada cliente](#peticiones-de-cada-cliente): cuándo vuelve a empezar su cuenta |
| `setCIS` | 1000 | De 10 a 50 000 ms, de `CII` a 66 × `CII` | Su ventana |
| `setCII` | 100 | De 1 a `CIS`, con `CIS`/`CII` ≤ 66 | Las peticiones en cada ventana |
| `setCGL` | 0 (sin límite) | 0, o de 10 a 1 000 000 | Las peticiones por segundo de todo el servidor. Si se pasa, 503 con `Retry-After: 1` |
| `setCGP` | 0 (4 por CPU, 16 como mínimo) | 0, o de 1 a 100 000 | Los [scripts que se ejecutan a la vez](#scripts-a-la-vez) |
| `setRT` | `5s` | `0s` (sin límite), o de 100 ms a 15 min, al menos 2 × `RHT` | El tiempo en que llega una petición entera, con su cuerpo |
| `setRHT` | `1s` | `0s` (usa `RT`), o de 50 ms a 7,5 min, como máximo `RT` / 2 | El tiempo en que llegan sus cabeceras |
| `setWT` | `10s` | `0s` (sin límite), o de 100 ms a 30 min | El tiempo de una respuesta, y de un script |
| `setWFT` | `0s` (usa `WT`) | `0s`, o de 100 ms a 24 h | El tiempo para enviar un archivo, para las descargas grandes |
| `setIT` | `2s` | `0s` (usa `RT`), o de 100 ms a 5 min | El tiempo que se mantiene una conexión sin uso |
| `setBT` | `1m` | `0s` (sin límite), o de 1 s a 24 h | Cuánto puede estar una petición de un [proxy](#proxies) sin que pase un byte en ningún sentido |
| `setBR` | 1024 | De 16 a 10 000 | Las [peticiones a la vez a cada backend](#peticiones-a-un-backend) de un proxy |

- Los tiempos se escriben con su unidad: `500ms`, `10s`, `5m`.
- `CIS`/`CII` y `RT`/`RHT` dependen uno del otro: un cambio de cualquiera que rompa la condición recibe 400.
- Un navegador envía unos 1200 bytes de cabeceras, más las cookies, y por HTTP/2 cada una cuenta 32 bytes más: deje `MHB` al menos 2048 bytes por encima de `MUB`. Si no, la respuesta, también la de un 200, dice cuánto basta.
- `setMHB` no puede bajar de las cabeceras de la propia petición que lo pone más 1024 bytes, ni `setMBB` de 1024: el panel ya no podría deshacerlo.
- `WT` cuenta desde las cabeceras de la petición; para un script, desde que arranca, con su cuerpo entero y su turno; para una acción del panel, desde su respuesta.

#### Peticiones de Cada Cliente

- Un cliente es una dirección IPv4 o un /64 IPv6. Puede hacer `CII` peticiones por ventana de `CIS` de media: a los `t` ms, `CII` × (⌊`t`/`CIS`⌋ + 1) en total, así que puede usar después lo que no usó en una ventana. La cuenta vuelve a empezar al final de la ventana en que se cumple `CIL`.
- Una petición más recibe 429 y bloquea al cliente 5 segundos, cerrando sus conexiones nuevas. `Retry-After` dice cuándo pasará una petición.
- Turbo cuenta 200 000 clientes. Pasado ese número, uno nuevo comparte la cuenta de su red: un /24 o un /48 (25 000), después un /16 o un /32 (3125) y después una sola, `*`. Una cuenta compartida responde 429 pero no cierra ninguna conexión, y `turbo.denials` nombra la red.
- `CGL` cuenta segundos fijos: una ráfaga entre dos puede llegar al doble de su valor.

#### Scripts a la Vez

- Una petición que no consigue turno en 2 segundos recibe 503 con `Retry-After: 2`. Los turnos se dan por orden de llegada, pero mientras otros esperan un cliente puede tener una cuarta parte, y un /48 IPv6 la mitad.
- Un CGI devuelve su turno al terminar, y no cuando su cliente ha recibido la respuesta, que espera en memoria y en archivos temporales. Si están llenos, o lo está la parte del cliente, el CGI espera a su cliente con su turno. Un cliente puede tener así una cuarta parte de los turnos (un /48, la mitad): si pasa de ahí, la respuesta se corta.
- Los cuerpos de las peticiones también esperan ahí: uno que no cabe recibe 503 con `Retry-After: 2`. Un cliente puede ocupar una cuarta parte del espacio, y un /48 la mitad.

#### Peticiones a un Backend

- Un backend es un host y un puerto, se escriban como se escriban, y sean cuales sean los proxies y los sitios que llevan a él. Un cliente puede ocupar una cuarta parte de `BR`, y un /48 IPv6 la mitad.
- Una más espera su sitio hasta 2 segundos, por orden de llegada, y después recibe 503 con `Retry-After: 2`. También lo recibe, al momento, la que encuentra 1024 esperando al mismo backend, 256 de su cliente o 512 de su /48.
- Un WebSocket y una respuesta abierta (eventos, una espera larga) ocupan su sitio hasta que terminan: suba `BR` si muchos visitantes mantienen uno abierto. Siguen aunque se cambie o se borre su proxy, hasta que Turbo se detiene.

#### El Directorio de Sitios (`setM`)

La ruta puede ser relativa al directorio de trabajo o usar `{TURBO_CURRENT_DIR}`, y se guarda como está escrita.

- **Si el directorio tiene un `turbo.config`**, se aplica entero, y la respuesta dice qué cambia de `PA` y de las credenciales. Si su `M` lleva a otro directorio, se pone ese, y la respuesta lo nombra. Turbo sigue dos directorios como máximo, contados desde aquel en que arranca.
- **Si no lo tiene**, se quedan los ajustes, las credenciales y las listas en uso (`@`, `_`, `#`), y el siguiente `setC` los escribe ahí.

| Respuesta | Cuándo (con un 400 no cambia nada) |
|---|---|
| 200 `"Sites directory set"`, y lo que sigue | Se ha cambiado |
| 400 `"Sites directory not found"` | No existe |
| 400 `"Sites directory can't be read"` | No se puede listar |
| 400 `"Sites directory unchanged"` | Es el que está en uso, quizá escrito de otra forma |
| 400 `"The sites directory is not changed. …"`, o dónde está el error | Su `turbo.config` no se puede usar, o su `M` no lleva a ninguna parte o vuelve atrás |

#### Guardar (`setC`)

Escribe `turbo.config`, con un hash de la contraseña y nunca la contraseña. Respuestas: `"Configuration saved"` o, con 400, `"Error saving"`, que da el motivo si no está el disco de los sitios ([§6.2]).

- Si el archivo es de una versión posterior de Turbo, guardar pierde sus ajustes nuevos: 400, salvo con `a=overwrite`.
- Si el directorio de sitios no es aquel en que arranca Turbo, ese recibe además un `turbo.config` que solo lleva a él.

| Copia hecha antes de escribir, junto al archivo | De |
|---|---|
| `turbo.config.v<esquema>.bak` | Un archivo de otro esquema |
| `turbo.config.<fecha>.bak` | Un archivo cambiado fuera de Turbo y sin aplicar |
| `turbo.config.invalid.<fecha>.bak` | Un archivo que no es JSON válido |

#### El Archivo `turbo.config`

```json
{
  "^": { "v": "2" },
  ".": { "M": "{TURBO_CURRENT_DIR}", "U": "admin", "PH": "pbkdf2-sha256$…", "PA": "admin.example.com", "WFT": "10m" },
  "example.com": {
    "": {
      "!": { "S": "1", "E": "me%40example.com", "D": "uploads" },
      "=": { "/old/": "/new/{REWRITE_COMPLEMENT}", "/api/": "proxy>http://127.0.0.1:3000" },
      "$": { "webmanifest": "application/manifest+json" },
      ".": { "Cache-Control": "=EXT in ['css', 'js'] ? 'max-age=31536000' : 'no-cache'" },
      "?": { "php": "/usr/bin/php-cgi", "lua": "dx>/opt/turbo-dx/dx-lua" },
      "-": { "index.php": "1", "index.html": "2" },
      "&": { "example.org": "" }
    },
    "api": { "!": { "S": "1", "D": "" }, "-": { "index.html": "1" } }
  },
  "_": { "+": "-p-" },
  "@": { "203.0.113.7": "1798761600" },
  "#": { "404": "Not found" }
}
```

| Clave | Contenido |
|---|---|
| `^` | `v`, el esquema: `2`. Sin él, el archivo es del esquema 1 |
| `.` | Los ajustes de las tablas de arriba, por el nombre que sigue a `set`; `U`, el usuario; `PH`, el hash de la contraseña; `PCE` y `PCA` ([§8.2]); `CM`, `CE`, `CT` y `PCM` ([§8.6]). Una `P` con una contraseña en texto plano (de 1 a 64 bytes) se lee si no hay `PH`, y se guarda como un hash |
| Un sitio | Sus subdominios, `""` para el propio sitio, con las listas de [§4.3]. En `!`, `E`, `A` y `D` van codificados para URL. `*` se escribe tal cual en los nombres, y como `#` en las carpetas |
| `_`, `@`, `#` | Las listas de [§4.1], como `"clave": "valor"` |

Los números se pueden escribir con comillas o sin ellas, y los ajustes de `!` también como `true` y `false`.

- **Turbo mira el archivo cada 30 segundos** y, si cambió, lo aplica entero: lo que ya no tiene deja de aplicarse, y también los cambios que no se guardaron. Si no se puede leer, lo intenta otra vez.
- **Una entrada que no se puede usar** se descarta, con un aviso en el registro. Un preprocesador o una expresión, en cambio, se conserva, y lo que cubre responde 500, para que ningún script se sirva como texto ni falte ninguna cabecera.
- **Un ajuste fuera de su rango** toma su valor por defecto. Si `CIS`/`CII` o `RT`/`RHT` no encajan, primero toma el suyo `CII` o `RHT`, y después `CIS` el suyo, o `RHT` `0s`.
- **Sin `D`,** una sección con preprocesadores es de una versión anterior a la v2.7.0: sus scripts pueden escribir en toda la `@`, como hasta entonces. Una sin preprocesadores, en ninguna carpeta.
- **Los índices** de un sitio o de un subdominio son solo los que lista su sección. Un sitio sin `""` recibe `index.html`. Un sitio que se quita del archivo se sigue sirviendo, con los valores por defecto, mientras esté su carpeta.
- **Sin `U` o sin `PH`**, los que están en uso siguen hasta que Turbo se detiene. El siguiente arranque tiene los de fábrica.

**El archivo no es válido**, y no se aplica nada de él, si no es un objeto JSON, un objeto repite una clave, un sitio o una lista no es un objeto, una lista está fuera de una sección o tiene un nombre desconocido, la clave de un sitio o de un subdominio no es un nombre válido en minúsculas (`Example.com`, `example.com.`), `PA`, `U`, `PH` o `P` no se pueden usar, o `M` lleva a un directorio que no existe o que no se puede listar. Turbo no arranca con él; si ya está en marcha, conserva la configuración en uso.

---

## 6. API de Gestión de Recursos del Sitio (Añadir y Eliminar)

Todas las acciones llevan el sitio en `s` y el subdominio en `d`, vacío para el propio sitio. Los comodines se envían con `*` (`*.example.com`). Si no se envía un parámetro, aunque sea vacío, 400 `"Missing data"`; si el sitio no está, `"Site not found"` o `"Subdomain not found"`.

### 6.1. Añadir/Actualizar Recursos (`add<Tipo>`)

| Endpoint | `a` | `b` | Respuestas: 200, y 400 |
|---|---|---|---|
| `addSite` (solo `s`) | | | `"Site added"`; `"Site already exists."` |
| `addSubdomain` | | | `"Subdomain added"`; `"Subdomain already exists"` |
| `addRewrite` | [Origen](#reescrituras) (`/old`) | Destino (`/new`, `https://…`), un [proxy](#proxies) (`proxy>http://…`), o una expresión (`=…`, [§6.3]) | `"Rewrite created"`, `"Rewrite changed"`; `"Rewrite unchanged"`, `"Invalid relative address"`, `"Relative address too long"`, `"Invalid rewrite"`, `"Rewrite too long"`. De un proxy, `"Proxy created"`, `"Proxy changed"`; `"Proxy unchanged"`, o el motivo |
| `addMIME` | [Extensión](#tipos-mime-y-cabeceras) (`png`) | Tipo, de 4 a 128 bytes (`image/png`) | `"MIME created"`, `"MIME changed"`; `"MIME unchanged"`, `"Invalid MIME"`, `"MIME too long or too short"`, `"Invalid extension"`, `"Extension too long"` |
| `addHeader` | Nombre, de 1 a 48 bytes: letras, dígitos, `-`, `.` | Valor, de 1 a 512 bytes, o una expresión ([§6.3]) | `"Header created"`, `"Header changed"`; `"Header unchanged"`, `"Header reserved"`, `"Invalid header"`, `"Header too long or too short"`, `"Content too long or too short"` |
| `addPreprocessor` | Extensión (`php`) | [Programa](#preprocesadores) (`/usr/bin/php-cgi`), o `dx>` y un worker ([§6.4]) | `"Preprocessor added"`, `"Preprocessor modified"`; `"Preprocessor unchanged"`, `"Preprocessor not found"`, `"Invalid preprocessor"` (una carpeta), `"Invalid preprocessor protocol."`, `"Preprocessor path too long or too short"` |
| `addIndex` | [Nombre de archivo](#índices), de 1 a 48 bytes | | `"Index assigned"`; `"Index unchanged"`, `"Invalid index file"`, `"Index file too long or too short"` |
| `addAlias` | Host | | `"Alias assigned"`; `"Alias unchanged"`, `"Alias already assigned"`, `"Wildcards not allowed"`, `"The alias is a site's host"` |

`addMIME`, `addHeader`, `addPreprocessor` y algunos `addRewrite` piden además la contraseña actual en `c` ([§1.2]).

#### Sitios, Subdominios y Alias

- **Un nombre** tiene letras minúsculas, dígitos, `-` y `.`, 220 bytes como máximo y 63 en cada etiqueta. `*` solo puede ser su primera etiqueta. Si no, `"Invalid address"`, `"Invalid characters"` o `"Too long"`.
- **A un host lo sirve el nombre más cercano:** el que es el host entero, y después el comodín con más escrito detrás de su `*`. Con el subdominio `*.dev` en `example.com` y un sitio `*.example.com`, el primero sirve `x.dev.example.com`, y el segundo, `other.example.com` y `dev.example.com`.
- **Lo que está bajo el nombre de un sitio es solo de ese sitio.** Con un sitio `b.example.com`, `a.b.example.com` necesita el subdominio `a` o `*` en él, o `a.b` o `*.b` en `example.com`. Un `*` en `example.com` no lo sirve: 404.
- **Un alias** es un host, sin comodines, que no cae bajo ningún sitio: `m.example.com` se rechaza si `example.com` es un sitio.

También se rechazan, con 400 y el motivo:

| Nombre | Respuesta |
|---|---|
| `turbo.dev`, `turbo.panel`, `turbo.certificates`, `turbo.config`, `turbo.visits`, `turbo.denials`; como subdominio, `fullchain.pem`, `privkey.pem` y los mismos con `.new` | `"Name reserved by Turbo: …"` |
| El nombre completo de otro sitio: `app.example.com` y el subdominio `app` de `example.com` | `"The key app.example.com already belongs to another site (app.example.com)"` |
| El host de un alias | `"… is an alias of …: delete it first"` |
| Una dirección IP, que solo sirve el sitio `*` | El motivo |
| Un sitio que Turbo conserva sin su carpeta (`~`) | `"… is kept, with its settings…"`: véase `delSite` ([§6.2]) |
| Un host del panel | El motivo ([§1.2]) |

#### Reescrituras

**El origen** es una ruta que empieza por `/`, de 128 bytes como máximo, sin `//` ni `..`. Se compara con la ruta decodificada de la petición (`/a b` toma `/a%20b`).

- Uno que termina en `/` toma todo lo que hay dentro, y la carpeta nombrada sin la `/`: `/private/` también toma `/private`. Va primero la ruta exacta, y después la carpeta más larga.
- Toma todas las formas de escribir la ruta que abren el mismo archivo en el disco del sitio: `/PRIVATE/` en Windows y macOS, una letra con su acento aparte, caracteres invisibles. Si el disco no lo puede decir, se aplica.

**El destino** tiene 512 bytes como máximo, sin `..` ni, después de su esquema, `//`:

| Empieza por | La respuesta |
|---|---|
| `/` | Esa ruta del sitio, sin cambiar la URL del visitante. Una que sale del sitio, o que no podría ser una petición (`\`, una `/` o una `\` codificada, `%00`, caracteres de control, UTF-8 inválido, un segmento que termina en `.` o en un espacio), recibe 404. Un fragmento (`#…`) se descarta |
| `http://`, `https://` | Un 302 ahí. Si está escrito como un dominio a secas, se le añade la URI original; para enviar a su página principal, escriba una `/` detrás |

| Origen | Destino | Petición | Respuesta |
|---|---|---|---|
| `/blog/` | `/new/{REWRITE_COMPLEMENT}` | `/blog/a/b?x=1` | El archivo de `/new/a/b?x=1` |
| `/shop/` | `https://shop.example` | `/shop/a?x=1` | 302 a `https://shop.example/shop/a?x=1` |
| `/legacy/` | `https://app.example/#{REWRITE_COMPLEMENT}` | `/legacy/a/b?x=1` | 302 a `https://app.example/#a/b?x=1` |

**Las palabras clave** de un destino, que son también las variables de las expresiones. Otra recibe 400 `"Unknown keyword: {X}"`.

| Palabra clave | Valor |
|---|---|
| `{DOMAIN}`, `{SUBDOMAIN}`, `{SITE}` | El dominio del host que se sirve, las etiquetas que lo preceden (nada en el propio sitio) y los dos juntos. A través de un alias, los de su sitio o, si es un comodín, el alias |
| `{FIRST_DOMAIN}`, `{FIRST_SUBDOMAIN}`, `{FIRST_SITE}` | Lo mismo del host tal como se pidió, solo a través de un alias o de un dominio comodín; si no, nada |
| `{WILDCARD_DOMAIN}`, `{WILDCARD_SUBDOMAIN}`, `{WILDCARD_SITE}` | Lo mismo del nombre del sitio, con su `*` |
| `{FIRST_REQUEST}`, `{FIRST_QUERY}` | La ruta pedida, decodificada, y su consulta |
| `{DIR}`, `{FILE}`, `{EXT}` | La carpeta de esa ruta (nada para `/`), su archivo y su extensión, en minúsculas |
| `{REWRITE}`, `{REWRITE_COMPLEMENT}` | El origen, y lo que lo sigue en la ruta, con la consulta de la petición |

Cada valor se codifica según dónde va: en la ruta y en el fragmento, cada segmento, conservando `/`; en la consulta, como un solo valor. La consulta que trae `{REWRITE_COMPLEMENT}` se añade a la del destino, o va al final del fragmento. [Más sobre las palabras clave](https://turbo-server.github.io/es/#so-2).

**El host de una redirección** nunca puede ser uno que elija el visitante:

- Solo pueden ir en él `{DOMAIN}`, `{SITE}`, `{FIRST_DOMAIN}`, `{FIRST_SITE}` y las `{WILDCARD_…}`.
- `{SUBDOMAIN}` y `{FIRST_SUBDOMAIN}`, que bajo un comodín elige el visitante, solo pueden empezarlo, con un `.` y un dominio propio detrás: `https://{SUBDOMAIN}.example.org/`. Con una sola etiqueta (`https://{SUBDOMAIN}.com/`), el visitante elegiría el dominio entero, y el registro lo avisa.
- No puede estar vacío, tener una `\` ni empezar por `/`, `?` o `#`: 400 `"The target needs a host"`, o el motivo. Si una palabra clave no da nada y lo deja vacío, empezando por `.` o con `..`, esa petición recibe 500: `https://{SUBDOMAIN}.example.org/` en el propio sitio, o `https://{SUBDOMAIN}.{FIRST_DOMAIN}/` sin un alias.
- `{TURBO_CURRENT_DIR}`, una carpeta del servidor, no puede estar en un destino.

**Los parámetros de la consulta de un destino ganan** a los de la petición en un script: `/x` → `/app.cgi?role=user`, pedido como `/x?role=admin&z=1`, le da `z=1&role=user` en `QUERY_STRING` y `/x?z=1` en `REQUEST_URI`. También se quitan otras grafías que PHP toma por el mismo nombre (`user.role` por `user_role`, `role[]` por `role`). El script recibe 1000 parámetros como máximo, siempre con los del destino: no baje de ahí el `max_input_vars` de PHP.

#### Proxies

Un proxy es una reescritura cuya respuesta pide Turbo a otro servidor, el **backend**: un programa de la misma máquina, o un servidor de otra. El visitante solo ve el sitio.

En el panel están bajo **Add proxy**, aparte de las reescrituras, y su destino es solo la dirección: `http://127.0.0.1:3000`. En `turbo.config` y en `addRewrite`, que tienen los dos en la misma lista, `proxy>` delante del destino dice que es un proxy y no una redirección: `"/api/": "proxy>http://127.0.0.1:3000"`.

**El endpoint** es el [origen](#reescrituras) de una reescritura: `/api/` toma `/api` y todo lo que hay dentro, con cualquier método menos `CONNECT` (400), y `/`, el sitio entero. Un origen más largo gana, así que `/api/private/` → `/404.html` tapa una parte del backend, y una reescritura a una página del sitio la deja fuera de un proxy de `/`. Como eso es lo que la cierra, añadir o borrar cualquier reescritura en el endpoint de un proxy, o dentro de él, con las mayúsculas que sea, pide la contraseña actual ([§1.2]).

Lo que tapa una parte de un backend la tapa como sea que la escriba la petición, porque hay backends que toman formas distintas por la misma. Una petición que recibiría un proxy recibe 404 si una de esas reescrituras la tomaría cuando no contaran: las mayúsculas, los acentos, las letras que valen por otras (`ﬁ` por `fi`), una `/` final, los puntos y espacios con que termina un nombre, lo que sigue a un `;` en él, y el `::$DATA` de Windows.

- Una redirección a otra forma de escribir su propio origen, como `/blog` → `https://{SITE}/blog/`, no tapa nada.
- Turbo no sabe qué otros nombres da un backend a lo mismo, como los cortos de Windows (`PRIVAT~1`): lo que haya que cerrar, ciérrelo también allí.

**El destino** empieza por `http://` o `https://` y tiene un host, sin usuario ni contraseña, y si hace falta un puerto:

| Endpoint | Destino | Petición | Al backend se le pide |
|---|---|---|---|
| `/api/` | `http://127.0.0.1:3000` | `/api/users?x=1` | `/api/users?x=1`, tal como se escribió |
| `/api/` | `http://127.0.0.1:3000/{REWRITE_COMPLEMENT}` | `/api/users?x=1` | `/users?x=1` |
| `/api/` | `http://127.0.0.1:3000/v2/{REWRITE_COMPLEMENT}?key=7` | `/api/users?x=1&key=1` | `/v2/users?key=7&x=1` |
| `/api/` | `http://127.0.0.1:3000/` | `/api/users?x=1` | `/`, siempre: el registro lo avisa |

- Las palabras clave pueden ir en la ruta y en la consulta, nunca en el host. Ganan los parámetros del destino, como en un script.
- **Una expresión** ([§6.3]) puede elegir el backend, o quién entra: `proxy>=IP == '203.0.113.7' ? 'http://127.0.0.1:3000' : ''`. El host siempre está escrito en ella.
- Una petición que sube de su carpeta (`..`, también seguido de un `;`, que hay servidores que quitan), o que tiene una `\` o `%00`, recibe 404. Una con `%2F` llega tal como se escribió, o recibe 404 si el destino tiene una ruta.
- Con HTTPS, el certificado del backend tiene que valer para su nombre, según las autoridades en las que confía el sistema.

**El `Host` que recibe el backend** depende de cómo está escrita su dirección:

| El host del destino | `Host` | Para |
|---|---|---|
| Una dirección IP, `localhost` o un nombre sin puntos (`app`) | El que pidió el visitante, con su puerto | Programas propios, que hacen sus enlaces con él |
| Un dominio (`api.example.net`) | El dominio, con el puerto del destino | Servicios que eligen el sitio por él |

`X-Forwarded-Host` tiene siempre el del visitante. Para enviar el del visitante a un servidor que tiene un dominio, escriba su dirección IP, o un nombre sin puntos que lleve a él en el archivo `hosts` de la máquina. Bajo un comodín, el visitante elige el subdominio de ese `Host`.

**Qué más recibe el backend:**

- `X-Forwarded-For` con la IP del cliente, y `X-Forwarded-Proto` con `http` o `https`. Se quitan los que envíe un cliente; los de otro proxy que esté delante, en la misma máquina, se conservan, con la dirección de ese proxy añadida.
- Nunca llegan `Forwarded`, `X-Real-IP`, `X-Original-URL`, `X-Rewrite-URL` ni ninguna cabecera con `_` en su nombre.
- Las demás cabeceras y el cuerpo, tal como llegan y mientras llegan, hasta `MBB`. Nunca salen las cookies de sesión del panel ni la cabecera `ok`.
- HTTP/1.1 siempre, use lo que use el visitante.

**Su respuesta** sale según llega, entera, con su estado, también si es un error. Las [cabeceras del sitio](#tipos-mime-y-cabeceras) sustituyen a las del mismo nombre, salvo una `Content-Security-Policy`, que va con la del backend: el navegador aplica las dos. `Server` es la de Turbo. No se aplican los tipos MIME, los índices, las páginas de error ni los archivos precomprimidos del sitio. Funcionan los eventos (`text/event-stream`) y los **WebSockets**, estos pedidos con un `GET` de HTTP/1.1 sin cuerpo, como hacen los navegadores: cualquier otra petición sigue sin pedir el cambio.

**Su tiempo** no lo limitan `WT` ni `WFT`, sino [`BT`](#5-api-de-configuración-general-setclave): cuánto puede estar sin que pase un byte en ningún sentido. Un programa que calla más tiempo tiene que enviar algo de vez en cuando: un WebSocket, un ping. El cuerpo de la petición tiene que llegar en `RT`, como el de un script: súbalo, con `MBB`, para las subidas grandes.

| Cuándo | El visitante recibe |
|---|---|
| Su cuerpo está mal formado o no llega en `RT`, o pasa de `MBB` | 400, o 413 |
| El backend no está, su certificado no vale o rompe el protocolo | 502 |
| Calla durante `BT` antes de responder | 504 |
| Tiene ya sus [`BR`](#peticiones-a-un-backend) peticiones | 503 con `Retry-After: 2` |
| El backend es el propio Turbo, directamente o a través de otro servidor | 508 |
| Termina a medias, o calla entonces durante `BT` | Lo que llegó, y la conexión se corta |

Un backend que pide algo a Turbo no debe enviarle el `Cdn-Loop` que recibió, o la petición recibe 508.

La página de esos errores es la de [§7.2], sin el motivo, que va al registro una vez por minuto como máximo. Los límites de cada cliente, las IP denegadas, HTTPS y el registro de visitas son los del resto del sitio.

**Cierre a la red el puerto del backend:** quien llega a él sin pasar por Turbo se salta los límites, las IP denegadas y lo que tapa una reescritura, y puede escribir `X-Forwarded-For`. Lo mejor es que solo escuche en `127.0.0.1`.

#### Tipos MIME y Cabeceras

- **Una extensión** es lo que sigue al último punto del nombre: `php`, no `blade.php`. Tiene 12 bytes como máximo: letras, dígitos y `-`, en mayúsculas o minúsculas. Una vacía es la de los archivos sin extensión.
- **Una cabecera** va con los archivos del sitio y las respuestas de sus scripts, y sustituye a la del mismo nombre, en mayúsculas o minúsculas. Se rechazan las propias de HTTP: `Content-Length`, `Transfer-Encoding`, `Connection`, `Keep-Alive`, `Proxy-Connection`, `TE`, `Trailer` y `Upgrade`.
- **En los errores de Turbo** para un archivo o un script (412, 413, 416, 500, 503, 504) también van las cabeceras del sitio, salvo las que dicen cómo guardar o decodificar un cuerpo, para que ninguna caché guarde el error: `Cache-Control`, `Expires`, `Surrogate-Control`, `X-Accel-Expires`, `ETag`, `Last-Modified`, `Content-Encoding`, `Content-Disposition` y las que terminan en `-Cache-Control`.

#### Preprocesadores

El programa ejecuta los archivos de una extensión: `cgi>`, el modo por defecto, lo arranca en cada petición; `dx>` lo mantiene en marcha ([§6.4]). Su ruta tiene 128 bytes como máximo, puede usar `{TURBO_CURRENT_DIR}` y debe existir. Se ejecuta en su propia carpeta, sin argumentos, con el usuario del sitio ([§8.5]). Si ese usuario no puede llegar al programa, la respuesta de `addPreprocessor` lo dice, con la orden que lo arregla.

| El script recibe | Valor |
|---|---|
| `SCRIPT_FILENAME`, `DOCUMENT_ROOT` | El archivo, y la `@` del sitio |
| `SCRIPT_NAME`, `PATH_INFO` | La ruta del script, tras la reescritura, y nada |
| `REQUEST_URI`, `QUERY_STRING` | Lo que pidió el cliente, y su consulta, con [los parámetros de la reescritura](#reescrituras) |
| `HTTP_*` | Las cabeceras, salvo las que tienen `_` en su nombre, las cookies de sesión del panel y la cabecera `ok` |
| `HOME`, `TMPDIR`, `TEMP`, `TMP` | La carpeta personal del usuario del sitio, que solo él lee ([§8.5]). En Windows, `USERPROFILE`, `TEMP` y `TMP` |

**Su respuesta**, en los dos modos:

- Un CGI da su estado en una cabecera `Status`. Se descartan las cabeceras de la conexión (`Transfer-Encoding`, `Connection`, `Keep-Alive`, `Trailer`, `Upgrade`…), un `Content-Length` escrito dos veces y un valor con caracteres de control.
- Sale entera cuando termina el script. Si el script lleva 100 ms callado, sale lo que escribió, y desde entonces todo sale al momento. Las cabeceras no salen solas con un 204, un 304, una redirección o un `Content-Length: 0`, a un `HEAD`, sin un `Content-Type` ni por HTTP/1.0.
- No salen más bytes de los que declara `Content-Length`, y ninguno con un 204 o un 304. Si son menos, la conexión se corta, para que la respuesta nunca parezca completa.
- Un script termina cuando su cliente se va o cuando vence `WT`: 504 si aún no había respondido.
- Su salida de error va al registro de Turbo, donde los mensajes iguales se agrupan una vez por minuto.

**En `turbo.config`**, un preprocesador que no se puede usar se conserva, con un aviso, y los archivos de su extensión responden 500, salvo que otra entrada los sirva. Una clave como `"php "`, `"*.PHP"` o `"blade.php"` cuenta como `php`.

#### Índices

- Se prueban en el orden en que se añadieron. Uno que está pero no se puede leer responde 503: no se sirve el siguiente en su lugar.
- Un sitio nuevo tiene `index.html`.
- El nombre es un solo archivo, válido en todos los sistemas según las reglas de las subidas ([§9]).

### 6.2. Eliminar Recursos (`del<Tipo>`)

| Endpoint | `a` | `b` | Respuestas: 200, y 400 |
|---|---|---|---|
| `delSite` | | Contraseña | `"Site deleted"`, `"Subdomain deleted"`; `"Site not found"`, `"Subdomain not found"` |
| `delRewrite` | Origen | Contraseña, si es un proxy o está en el endpoint de uno | `"Rewrite deleted"`, `"Proxy deleted"`; `"Rewrite not found"` |
| `delMIME` | Extensión | Contraseña | `"MIME deleted"`; `"MIME not found"` |
| `delHeader` | Nombre, en mayúsculas o minúsculas | Contraseña | `"Header deleted"`; `"Header not found"` |
| `delPreprocessor` | Extensión. Sus archivos se sirven entonces como texto, con su código fuente | Contraseña | `"Preprocessor deleted"`; `"Preprocessor not found"` |
| `delIndex` | Nombre de archivo | | `"Index deleted"`; `"Index not found"` |
| `delAlias` | Host | | `"Alias deleted"`; `"Alias not found"`, `"Alias of another site"` |

**`delSite`** borra la carpeta del sitio, con sus subdominios, o la del subdominio de `d`. Antes termina todo lo que tengan en marcha los scripts de lo que borra ([§8.5]), vacía la carpeta personal de su cuenta y le quita la contraseña, salvo que sea la cuenta del sitio de un subdominio borrado, que se queda como está. La cuenta se queda: si el sitio vuelve, es la misma. Mientras lo hace, responden 503 con `Retry-After: 2`. Si su cliente cierra la conexión mientras espera, no se borra nada.

| Respuesta | Cuándo |
|---|---|
| 200 `"Site deleted, but some of its files couldn't be. They aren't served: delete their folder by hand (<carpeta>)"` | Algunos archivos son de otro usuario, por ejemplo. La carpeta es `.turbo-deleted-<aleatorio>`, y Turbo lo intenta otra vez al arrancar, una hora después o más |
| 200 `"Site deleted: Turbo forgets the settings it kept for it (no folder is deleted)"` | Estaba en `~` ([§4.1]), sin su carpeta. Si la carpeta está, o no se puede mirar, 400 |
| 400 `"Error deleting: the folder of <nombre> can't be moved, as while a download, a script or another program has something of it open: nothing is deleted. Try again later"` | En Windows, tras esperar unos 10 segundos |
| 400 `"Without b.example.com, the site *.example.com would serve panel.b.example.com, where the panel answers: use another host for the panel (PA) first. Nothing is deleted"` | Otro sitio tomaría un host del panel |

#### Mientras No Está el Disco de los Sitios

No está mientras el directorio de sitios falta o no se puede listar, o mientras en su lugar hay otro sin su `turbo.config` y sin la carpeta de ninguno de sus sitios (un punto de montaje vacío). Entonces `addSite`, `addSubdomain`, `delSite`, `setC`, y `cfgC` y `cfgPC` con `a=1`, reciben 400 con el motivo, y no cambia nada. Un directorio nuevo y vacío se usa cuando tiene la carpeta de un sitio, que Turbo ve en 30 segundos como máximo. Cuando vuelva el disco, mire si siguen ahí los cambios que no se guardaron: puede haberse aplicado otra vez su `turbo.config`.

### 6.3. Expresiones en Cabeceras y Reescrituras

El valor de una cabecera y el destino de una reescritura o de un [proxy](#proxies) se pueden calcular en cada petición. Un valor que empieza por `=` es una expresión, también en `turbo.config`; el panel pone el `=` por sí solo. La de un proxy va detrás de su marca: `proxy>=…`. Una cabecera fija que empieza por `=` se escribe `='=texto'`.

```text
Cache-Control                 =EXT in ['css', 'js'] ? 'public, max-age=31536000' : 'no-cache'
Access-Control-Allow-Origin   =oneOf(HEADER('Origin'), ['https://app.example', 'https://admin.example'])
Content-Disposition           =EXT == 'pdf' ? 'attachment; filename=' + quoted(FILE) : ''
/go  →                        ='https://' + oneOf(QUERY('to'), ['a.example', 'b.example']) + '/x'
```

**El lenguaje** es un subconjunto de CEL (Common Expression Language), sin bucles:

| Elemento | Significado |
|---|---|
| `'texto'`, `"texto"` | Un texto. Sus únicos escapes son `\\`, `\"` y `\'`; no puede tener saltos de línea |
| `a + b` | Los dos textos unidos |
| `c ? a : b` | `a` si se cumple `c`; si no, `b` |
| `a == b`, `a != b` | Dos textos, o dos condiciones, iguales o no |
| `a in ['x', 'y']` | `a` es uno de los textos de la lista |
| `!c`, `c && d`, `c \|\| d`, `(…)` | No, y, o, y la agrupación |

**Las variables** son las [palabras clave de las reescrituras](#reescrituras), sin sus llaves, y:

| Variable | Valor |
|---|---|
| `IP` | La dirección IP del cliente |
| `HTTPS` | Una condición: la petición llegó por HTTPS |
| `METHOD` | El método de la petición |
| `PATH` | Solo en una cabecera: la ruta del archivo que se sirve |

En una cabecera, `DIR`, `FILE`, `EXT` y `PATH` son los del archivo que se sirve, tras la reescritura y el índice. En una reescritura, los de la ruta como se escribió: una condición como `FILE == 'a.txt'` no ve `A.TXT` donde el disco toma los dos por el mismo archivo. Para cerrar un archivo, use una reescritura propia, o diga cuáles están abiertos.

**Las funciones:**

| Función | Da |
|---|---|
| `HEADER('Nombre')` | Esa cabecera de la petición, con sus valores unidos por `, `. `HEADER('Host')` es el host que eligió el sitio |
| `QUERY('nombre')` | Ese parámetro de la consulta, decodificado (`+` es un espacio). Solo `&` separa los parámetros |
| `COOKIE('nombre')` | Esa cookie, tal como llegó, sin decodificarla |
| `oneOf(v, ['x', 'y'])` | El texto de la lista que es igual a `v`, o `''` |
| `token(v)` | `v` si tiene de 1 a 128 caracteres de `A-Z a-z 0-9 . _ ~ -`, o `''` |
| `quoted(v)` | `v` entre comillas dobles, con sus `\` y `"` escapadas. No en `Set-Cookie`, `Content-Security-Policy`, `Content-Security-Policy-Report-Only` ni `Refresh`, donde las comillas no protegen |
| `urlencode(v)` | `v` con todo lo que no es `A-Z a-z 0-9 . _ ~ -` como `%XX`. Un destino lo toma tal cual |
| `lower(v)`, `upper(v)` | `v` en minúsculas o mayúsculas (letras ASCII) |
| `v.startsWith(s)`, `v.endsWith(s)`, `v.contains(s)` | Una condición |
| `v.matches('patrón')` | Una condición: `v` cumple el patrón (sintaxis RE2) |

- Los nombres y los patrones se escriben en la expresión, entre comillas.
- Lo que no está da `''`. También un parámetro o una cookie que los scripts podrían leer de formas distintas (`dx-lua` y PHP): uno repetido con otro valor, un array (`id[]`), otra grafía que PHP toma por el mismo nombre (`id.x`, `id_x`), una cookie con `%XX`, comillas o espacios alrededor, o uno que llega después de los 1000 primeros.
- Por eso, deje pasar lo que reconoce, `QUERY('id').matches('^[0-9]+$')`, en lugar de detenerlo, `QUERY('role') != 'admin'`, que también se cumple con esos `''`.
- Las credenciales no se pueden leer: las cabeceras `Cookie`, `Authorization`, `Proxy-Authorization` y `ok`, y las cookies `turbo_session` y `__Host-turbo_session`.

**Qué puede ir dónde.** Se comprueba al añadir la expresión (400 `"Expression: … (position N)"`) y otra vez en cada petición:

- **Una cabecera** no puede llevar lo que envía el cliente tal como llegó (`HEADER`, `QUERY`, `COOKIE`, `FIRST_REQUEST`, `FIRST_QUERY`, `DIR`, `FILE`, `EXT`, `PATH`, `REWRITE_COMPLEMENT`, `METHOD`): pasa por `oneOf`, `token`, `quoted` o `urlencode`. Una condición puede leer cualquier cosa.
- **`Refresh`, `Location` y `Content-Location`**, que un navegador sigue, tampoco pueden llevar `SUBDOMAIN` ni `FIRST_SUBDOMAIN`, salvo por `oneOf`: redirija con una reescritura. En otras cabeceras que nombran un origen (`Access-Control-Allow-Origin`, `Content-Security-Policy`, `Link`), escriba detrás un `.` y un dominio propio.
- **Un destino** empieza por un texto de la expresión: `/…`, `http://…` o `https://…`. Sigue las reglas de un [destino escrito como texto](#reescrituras), también las del host de una redirección, que se puede elegir con `oneOf`. Lo que da en la petición dice si es un dominio a secas.
- **El destino de un proxy** puede ser una dirección, `http://…` o `https://…`, una ruta del sitio o `''`, uno para cada caso. El host de la dirección, con su puerto, está escrito en la expresión o se elige con `oneOf`: no puede haber ninguna variable en él.
- El registro avisa si un valor que puede no dar nada dejaría `//` o `..` en un destino: `'/' + EXT + '/x'`, o `/{EXT}/x` como texto.

**El resultado:**

- `''` no envía la cabecera, o no aplica la reescritura o el proxy.
- Las cabeceras que lee una expresión, y `Cookie` si lee una, se añaden a `Vary`.
- Si falla en una petición, la respuesta es 500, antes de que se ejecute el script, y el registro dice por qué. Una de `turbo.config` que no compila responde 500 hasta que se corrige: en todo el sitio si es una cabecera, en las rutas del origen si es una reescritura o un proxy.

| Límite | Valor |
|---|---|
| La expresión | 2048 bytes, 512 elementos, 32 niveles de paréntesis, `!`, llamadas y `? :` |
| Una lista | 64 textos de 512 bytes |
| Los patrones de `matches` | 256 bytes cada uno, y 1000 pasos en total una vez compilados (`\pL{1000}` tiene miles) |
| El nombre que lee `HEADER`, `QUERY` o `COOKIE` | 128 bytes |
| Un texto mientras se calcula | 8 KiB |
| El resultado | 512 bytes en una cabecera, sin caracteres de control; 2048 en un destino |

### 6.4. El Modo dx: Workers que Turbo Mantiene

Un preprocesador `dx>` mantiene en marcha su programa, un **worker**, y le da las peticiones una tras otra por su entrada y su salida estándar, en lugar de arrancarlo en cada una. En `turbo.config`: `"lua": "dx>/opt/turbo-dx/dx-lua"`. El worker para Lua, `dx-lua`, y la biblioteca para escribir otros están en [`dx/`](dx/README.md).

- **Cuántos hay:** tantos como peticiones de ese programa a la vez, dentro de `CGP`. Los sitios que nombran un programa y tienen el mismo usuario ([§8.5]) comparten sus workers. Uno sin uso durante 60 segundos termina en el minuto siguiente, y también el que lleve más tiempo sin uso cuando hay más de `CGP` entre todos los programas.
- **Cuando arranca uno,** tiene 5 segundos para escribir su saludo. Si falla, su programa no se vuelve a arrancar durante 1 segundo, después 2, 4… hasta 30, y entretanto sus peticiones reciben 500.
- **Cuándo se vuelve a usar uno:** solo tras un intercambio que terminó como dice el protocolo. Si no, se mata, con todo lo que arrancó.
- **Si un worker había terminado** cuando se le da una petición, la recibe otro, una vez: si no se le envió nada de ella, o si se puede repetir (`GET`, `HEAD`, `OPTIONS`, `TRACE`, `PUT` o `DELETE`, sin cuerpo) y no hubo respuesta. Un `POST` o un `PATCH` nunca se repite.

El resto es como en un CGI ([§6.1](#preprocesadores)): las variables, los turnos, `MBB`, `WT` y los filtros de la respuesta. Cambian dos cosas: un estado de error sin cuerpo recibe la plantilla del sitio, sin los `Content-Encoding`, `Content-Range`, `Content-Disposition`, `ETag` y `Last-Modified` del worker; y una cabecera `Status` es una cabecera más.

| Qué pasa | Respuesta | El worker |
|---|---|---|
| No arranca o no saluda, termina o rompe el protocolo, antes de que empiece su respuesta | 500 | Se mata |
| Vence `WT` antes de que empiece su respuesta | 504 | Se mata |
| Están en uso o arrancando todos los workers que permite `CGP` | 503 con `Retry-After: 2` | |
| Termina, rompe el protocolo o agota `WT` cuando ya empezó su respuesta | Se corta la conexión | Se mata |
| Envía menos de lo que dice su `Content-Length` | Se corta la conexión | Se vuelve a usar |
| El cliente se va | | Se mata |

El registro dice por qué, una vez por minuto como máximo.

**El protocolo DX 3** es el contrato para quien escriba un worker. Los enteros son sin signo y *little-endian*: el id tiene 64 bits, y el resto, 32.

```text
worker, una vez, al arrancar:   "DX3\n"
Turbo, una petición:            u64 id, u32 M, M bytes de pares, luego el cuerpo (CONTENT_LENGTH bytes)
worker, su respuesta:           u64 id, u32 H, H bytes (u32 estado, pares de cabeceras), luego trozos: u32 n, n bytes … u32 0
pares:                          u32 cantidad, y para cada uno: u32 longitud, nombre, u32 longitud, valor
```

- Los pares de una petición son las variables de un CGI, y `DX_TIMEOUT_MS`, los milisegundos que tiene el worker: lo que queda de `WT` menos una décima parte, 250 ms como máximo, para que responda a tiempo (0: sin límite). `CONTENT_LENGTH` solo llega con un cuerpo. `DX_GRANTS`, los accesos concedidos al script, está reservado: Turbo aún no lo envía.
- La respuesta repite el id de su petición. Con otro id, o si se escribió algo antes de la petición, el worker se mata y la petición recibe 500.
- El estado va de 200 a 599. La cabeza tiene 64 KiB como máximo, y cada trozo, 1 MiB.
- El worker lee la petición entera antes de responder, escribe solo el protocolo en su salida estándar (sus mensajes van a la salida de error, y de ahí al registro) y termina cuando se cierra su entrada.
- No guarda nada de una petición para la siguiente, que puede ser de otro sitio, y comprueba que `SCRIPT_FILENAME` está dentro de `DOCUMENT_ROOT` antes de leerlo.

---

## 7. API de Seguridad Global e Interfaz

### 7.1. Control de IPs Denegadas

Una IP denegada recibe 429, con los segundos que quedan en `Retry-After`, y se cierran sus conexiones nuevas.

| Endpoint | `s` | `d` | `b` | Respuestas: 200, y 400 |
|---|---|---|---|---|
| `addDenied` | Dirección IPv4, o IPv6, que deniega todo su /64 | Fecha UNIX del final; `0` o una pasada borra la denegación | Contraseña | `"Denied IP added"`, `"Denied IP modified"`, `"Denied IP removed"`; `"Denied IP unchanged"`, `"Invalid IP"`, `"Invalid UNIX date"`, `"Expired UNIX date"` |
| `delDenied` | La dirección | | | `"Denied IP removed"`; `"IP not found"` |

No se pueden denegar la dirección que lo pide (`"Current IP"`) ni las de loopback (`"Loopback IP"`), ni otra del mismo /64.

### 7.2. Respuestas a Códigos HTTP

La plantilla de una página de error, para todos los sitios. `{TURBO_RESPONSE_CODE}` es el código.

| Endpoint | `s` | `d` | `b` | Respuestas: 200, y 400 |
|---|---|---|---|---|
| `addHttpCodeResponse` | Código de 400 a 599, o `0` para los que no tienen la suya | Plantilla, de 1 a 2048 bytes, con saltos de línea si hacen falta | Contraseña | `"Response saved"`; `"Response unchanged"`, `"Invalid HTTP code"`, `"HTTP code out of range"`, `"Response too short or too long"` |
| `delHttpCodeResponse` | El código | | Contraseña | `"HTTP code response removed"`; `"Response not found"`, `"Fixed response"` para `0` |

Para recuperar el texto original de `0`, quítelo de `turbo.config`.

Una página de error lleva la política de [§1.2], y `sandbox`: no ejecuta scripts, no redirige, no envía formularios ni carga estilos, fuentes o imágenes externos. Sirven los estilos en línea y las imágenes `data:`.

### 7.3. Reemplazo Global de Caracteres en URIs

Se suman a los de [§2.1], y se deshacen en los mismos parámetros.

| Endpoint | `s` | `d` | `b` | Respuestas: 200, y 400 |
|---|---|---|---|---|
| `addCharsReplace` | Los caracteres, de 1 a 4 bytes, sin letras ni dígitos | Su token, de 2 a 16 bytes | Contraseña | `"Character replacement saved"`; `"Replacement unchanged"`, `"Fixed replacement"`, `"Letters and digits are never replaced"`, `"No character"`, `"Too many characters"`, `"Replacement too short or too long"` |
| `delCharsReplace` | Los caracteres | | Contraseña | `"Character replacement removed"`; `"Replacement not found"`, `"Fixed replacement"` |

Un token no puede tener un carácter reemplazado, ni contener otro token o estar dentro de uno: 400 con el motivo.

---

## 8. API de Certificados SSL y Redirecciones (`cfg<CLAVE>`)

`POST /admin:inside:cfg<CLAVE>`, con el sitio en `s` y el subdominio en `d` (vacío para el propio sitio). `cfgPC`, `cfgAC`, `cfgPM` y `cfgPN` no llevan ninguno de los dos.

| Endpoint | `a` | Qué hace | Respuestas: 200, y 400 |
|---|---|---|---|
| `cfgC` | `1` o `0` | Emite o borra el certificado | Véase [§8.1] |
| `cfgPC` | `1` o `0` | Lo mismo con el del panel | Véase [§8.2] |
| `cfgAC`, `cfgM`, `cfgPM`, `cfgN`, `cfgPN` | Un modo, o `1` o `0` | Los certificados automáticos | Véase [§8.6] |
| `cfgS` | `1` o `0`, exactamente | Activa o desactiva HTTPS ([§8.3]) | `"HTTPS redirect enabled"`, `"HTTPS redirect disabled"`; `"HTTPS redirect already enabled"`, `"SSL certificates invalid or missing"`, `"Invalid value: 0 or 1"` |
| `cfgR` | `1` o `0` | Redirige `www.<sitio>` a `<sitio>` (301) | `"Redirect to root enabled"`, `"Redirect to root disabled"`; con `cfgW` activado, `"Redirect to www enabled"` |
| `cfgW` | `1` o `0` | Redirige `<sitio>` a `www.<sitio>` (301) | `"Redirect to WWW enabled"`, `"Redirect to WWW disabled"`; con `cfgR` activado, `"Redirect to root enabled"` |
| `cfgE` | E-mail, o vacío para quitarlo | El e-mail para Certbot. Sin él, el certificado se queda pero no se renueva | `"E-mail saved"`, `"E-mail removed"`; `"E-mail unchanged"`, `"Invalid e-mail value"`, `"Invalid e-mail length"` |
| `cfgA` | `dns-<proveedor>` (`dns-route53`), o vacío para webroot | Cómo prueba Certbot el dominio. Con uno equivocado, fallan las renovaciones | `"Adapter saved"`; `"Invalid adapter: dns-<provider> is accepted"` |
| `cfgZ` | `1` o `0` | Archivos precomprimidos ([§8.4]) | `"Precompressed files enabled"`, `"Precompressed files disabled"` |
| `cfgU`, `cfgK`, `cfgD` | Un nombre, una contraseña o carpetas | El usuario que ejecuta los scripts, y dónde puede escribir | Vea [§8.5] |

- Algunas piden la contraseña actual en `b` ([§1.2]). `d` se envía siempre, aunque esté vacío.
- `cfgR` y `cfgW` se excluyen. Son solo para el propio sitio (`d` vacío), y no para el sitio `*`: si no, 400 con el motivo. No redirigen los alias de un sitio comodín. `cfgR` no se desactiva si un sitio comodín serviría entonces un host del panel.
- Un e-mail tiene de 5 a 40 bytes, una `@`, un dominio con un punto, y ni espacios, ni `#`, ni `--`, ni un `-` al principio.

### 8.1. Detalle Operativo: Emisión de Certificados (`cfgC`)

| Parámetro | Con `a` | Significado |
|---|---|---|
| `z` | `1` o `0` | El e-mail, como en `cfgE`. Se guarda, aunque la acción falle después |
| `y` | `1` o `0` | El adaptador, como en `cfgA`. También se guarda. Uno vacío se ignora |
| `x` | `0` | `1`: además, deja de usar el certificado. Sin él (o con `0`), el que está en uso sigue hasta que se instala otro o se reinicia Turbo |

**Para emitirlo,** envíe `a=1`, y repita la petición mientras la respuesta sea 202. El panel lo hace cada 5 segundos, durante 11 minutos como máximo.

| Código | Cuerpo | Significado |
|---|---|---|
| 202 | `{"message":"Please wait, certificate in process","status":"WAIT"}` | Acaba de empezar |
| 202 | `{"message":"Please wait, certificate being processed","status":"WAIT"}` | Certbot está trabajando. Tiene 3 minutos, o 10 con un adaptador |
| 202 | `{"message":"Please wait, certificate busy on <dominio>","status":"WAIT"}` | Certbot está trabajando para otro sitio. Turbo lo intenta otra vez cada 30 segundos |
| 200 | `"SSL certificate active"` | El certificado está en su sitio y aún no le toca renovarse: no se ejecuta Certbot |
| 400 | `"E-mail required to create the certificate"` | No hay un e-mail guardado ni enviado |
| 400 | La salida de Certbot, `"Certbot is not installed"`, `"Certbot can't be run: …"`, `"Certbot didn't end within its time limit (3m0s) and was stopped"`… | Falló el último intento, también uno de la renovación automática. Se responde una vez: la petición siguiente lo intenta de nuevo |
| 400 | `"The certificate wasn't asked for, as its files can't be written in their folder: …"` | Los permisos de la carpeta del sitio |
| 400 | `"The certificate was issued, but by the clock of this system it is already due for its renewal: check the clock"` | Está en su sitio. Pedirlo otra vez emitiría otro |

Certbot trabaja en `turbo.certificates/<sitio>` o, en Windows como administrador, en `C:\ProgramData\Turbo\certificates\<sitio>`. En Windows lee además `C:\Certbot\cli.ini`, sean cuales sean las carpetas que se le den: como administrador, Turbo crea `C:\Certbot` solo para los administradores si no está, y no ejecuta Certbot mientras otro pueda cambiar esa carpeta o ese archivo. Los `fullchain.pem` y `privkey.pem` nuevos van a la carpeta del sitio y se usan al momento; hasta entonces, siguen en uso los anteriores. Sin un adaptador, el sitio sirve los archivos de los desafíos tal cual: sin redirecciones, reescrituras, preprocesadores ni cabeceras calculadas.

**Para borrarlo,** envíe `a=0`:

| Código | Cuerpo | Significado |
|---|---|---|
| 200 | `"SSL certificate deleted"` | Se han borrado sus archivos |
| 200 | `"SSL certificate deleted, and no longer in use"`, `"SSL certificate no longer in use"` | Con `x=1`; el segundo, si no había archivos. El sitio conserva su ajuste `S`, pero no tiene HTTPS hasta que se instala otro certificado |
| 400 | `"No certificate"` | No hay archivos |
| 400 | `"Error deleting the SSL files"` | Uno de los dos no se puede borrar: no se borra ninguno |
| 400 | `"The certificate is being issued or renewed: delete it once Certbot is done"` | Certbot trabaja en él, o espera para hacerlo |

**Renovación automática.** Al arrancar y cada 24 horas, Turbo renueva los certificados que emitió, si el sitio tiene un e-mail y les toca: cuando les quedan 30 días, o un tercio de su vida si es menos (la mitad, en uno de menos de diez días). Si falla, lo intenta otra vez al día siguiente: el error está en `C` y en el registro. Los certificados puestos a mano no se renuevan; el registro avisa antes de que caduquen.

### 8.2. El Certificado Propio del Panel (`cfgPC`)

Un certificado para todos los nombres de host de `PA`, en la carpeta `turbo.panel/` del directorio de sitios. Funciona como `cfgC`, con estas diferencias:

| | |
|---|---|
| Parámetros | `a`, `z`, `y` y `b`. `z` se guarda como `PCE` e `y` como `PCA` en `.` de `turbo.config`. Un `y` vacío vuelve a webroot, que también es un cambio: pide la contraseña |
| Éxito | `"Panel certificate active"`, `"Panel certificate deleted"` |
| 400 | `"PA has no host of its own for the panel: add one first"`, `"No panel certificate"`, `"Error deleting the panel certificate files"` |
| `a=0` | También deja de usarlo, y su respuesta por HTTPS envía `Strict-Transport-Security: max-age=0`, para que los navegadores puedan volver a entrar al panel por HTTP |
| Estado | `PCC` de `sites` ([§4.1]): `true`, en uso y aún no le toca renovarse; `"WAIT"`, Certbot está trabajando; `false`, cualquier otra cosa |

Uno puesto a mano en `turbo.panel/` también se usa, pero no se renueva. En modo webroot, Turbo responde a los desafíos (`/.well-known/acme-challenge/<token>`) desde `turbo.panel/webroot`, solo en los hosts de `PA`.

### 8.3. Detalle Operativo: Activación SSL en Caliente (`cfgS`)

- **Con `a=1`**, Turbo carga `fullchain.pem` y `privkey.pem` de la carpeta del sitio y abre el puerto 443 (o `TURBO_HTTPS_ADDR`) si estaba cerrado, sin reiniciar. Desde entonces redirige el sitio de HTTP a HTTPS (301), en los hosts que cubre un certificado: un alias sin uno se sigue sirviendo por HTTP. En el modo automático ([§8.6]) no hacen falta los archivos: el sitio se redirige cuando tiene un certificado.
- **Con `a=0`**, deja de usar el certificado. Los archivos se quedan, y el puerto también. El host aún responde por HTTPS si lo cubre otro certificado en uso, como un comodín.
- En una conexión TLS, cada nombre recibe el certificado que lo cubre. Sin uno, o sin un nombre (acceso por IP), la conexión se rechaza.

### 8.4. Detalle Operativo: Archivos Precomprimidos (`cfgZ`)

Turbo no comprime. Con `cfgZ` en `1`, sirve las copias que un despliegue deja junto a cada archivo: `site.css.br` (Brotli) o `site.css.gz` (gzip) para `site.css`.

- **Quién recibe una:** un `GET` o un `HEAD` cuyo `Accept-Encoding` la acepta. Si acepta las dos, la de mayor `q`, y `br` si son iguales.
- **La respuesta** lleva `Content-Encoding`, el `Content-Type` del archivo y un `ETag` propio. Todos los archivos del sitio llevan `Vary: Accept-Encoding`.
- **El archivo va tal cual** si no hay copia, o está vacía, es una carpeta o no se puede leer; si la petición lleva `Range`; si la URL termina en `/index.html`; si un preprocesador ejecuta el archivo, o el sitio tiene uno para `br` o `gz`; y si el sitio pone `Content-Encoding` o `ETag`.
- **No se comparan las fechas:** quien cambia un archivo vuelve a hacer sus copias, o las borra.

### 8.5. Detalle Operativo: El Usuario de Cada Sitio (`cfgU`, `cfgK`, `cfgD`)

En Linux como root, y en Windows como administrador, los scripts de cada sitio se ejecutan con una cuenta del sistema que Turbo crea para él. Lee la `@` del sitio, escribe en las carpetas de `D` y en su carpeta personal, y no llega a los demás sitios ni a lo de Turbo. Un subdominio usa la de su sitio hasta que se le da una propia.

| Endpoint | `a` | Respuestas: 200, y 400 |
|---|---|---|
| `cfgU` | El nombre nuevo de la cuenta: `tb-` y de 1 a 17 letras minúsculas, cifras, `-` o `_`. Vacío, el que le puso Turbo o, en un subdominio, otra vez la cuenta de su sitio | `"User renamed"`, `"The subdomain has its own user now"`, `"The subdomain uses the user of its site"`; `"User name unchanged"`, `"User name taken"`, `"Invalid user name: …"`, `"The permissions of this site are still being set: try again"`, `"The @ of this site is that of …: change it there"` |
| `cfgK` | Una contraseña de 12 a 64 bytes, para usar la cuenta fuera de Turbo. Vacío, ninguna | `"Password saved. …"`, `"Password removed"`; `"The password must have 12 to 64 bytes, without control characters"`, `"The system refuses this password"`, `"This subdomain uses the user of its site: …"`, `"This user has no account in the system"`, `"The @ of this site is that of …: change it there"` |
| `cfgD` | Las carpetas de la `@` en las que los scripts pueden escribir, entre comas; `/` para toda, y vacío para ninguna | `"Writable folders saved"`; `"Folder not found: <carpeta>"`, `"Invalid folder: …"` |

- Los tres necesitan la contraseña actual del panel en `b`.
- **Sin usuarios** (`ISO` no es `1`, [§4.1]), `cfgU` y `cfgK` responden 400 `"Per-user isolation is disabled"`. `cfgD` guarda las carpetas para cuando los haya.
- **Con otro nombre,** la cuenta conserva su número y sus archivos, y los scripts en marcha siguen.
- **Un subdominio que cambia de cuenta** responde 503 a sus scripts mientras Turbo le da los archivos a la nueva. Al volver a la de su sitio, lo que la suya tenga en marcha termina, su carpeta personal se vacía y pierde la contraseña.
- **Una contraseña** no hace falta para los scripts, y ninguna consulta la devuelve. En Linux da a la cuenta un intérprete de órdenes, y permite entrar por SSH si el servidor acepta contraseñas: `DenyUsers tb-*` en `sshd_config` lo impide. En Windows, permite iniciar una sesión local, como hace `runas`; si se cambia fuera de Turbo, los scripts del sitio no se ejecutan hasta que se escriba también aquí.
- **`cfgD` se guarda con `setC`,** como los demás ajustes. Los otros dos se aplican en el sistema en el momento y no están en `turbo.config`. Repetir el mismo valor en `cfgD` vuelve a poner los permisos.
- **Si no se pueden poner los permisos,** la respuesta 200 termina en `", but its scripts won't run for now: …"`, con el motivo. Turbo lo vuelve a intentar cada 30 segundos, y mientras tanto los scripts responden 503.
- **Dos sitios cuya `@` es la misma carpeta,** o que tienen una dentro de otra, usan la misma cuenta, que se cambia en el que dice `UI`.
- **En Linux,** `turbo.config`, `turbo.visits`, `turbo.certificates`, `turbo.panel` y cada `privkey*.pem` de la carpeta de sitios se cierran a los sitios cada 30 segundos, también los que se ponen a mano. Lo que es de otro no se puede cerrar: el log dice cuál, y la orden que lo hace.
- **La carpeta de datos** (`STATE_DIRECTORY`) guarda las cuentas de los sitios, con sus números, nombres y contraseñas. Consérvela en un contenedor: sin ella, los sitios reciben cuentas nuevas (en Linux, nunca con el número de una `@`), sin los nombres ni las contraseñas que usted puso.
- **En Windows, con `/` en `D`,** la `@` recibe un archivo vacío `turbo.keep`, que los scripts no pueden borrar: una `@` que no está vacía no se puede sustituir por un enlace.
- **En Windows, lo que un script tiene abierto** y no suelta no se espera más de 2 segundos: su página responde 503 con `Retry-After: 2`. Para borrar un sitio, antes se termina lo que sus scripts tengan en marcha, si estorba.

### 8.6. Detalle Operativo: Certificados Automáticos (`cfgAC`, `cfgM`, `cfgPM`, `cfgN`, `cfgPN`)

En el modo automático, Turbo pide los certificados a una autoridad y los renueva por sí solo, sin Certbot: Let's Encrypt, o la de `TURBO_ACME_CA`. En el manual, son los de [§8.1] y [§8.2]. Hasta que se aceptan las condiciones de la autoridad, todos los sitios están en el modo manual.

**El modo** de un sitio es el elegido para él (`M`). Sin uno, es el manual si tiene un adaptador (`A`) y, si no, el global (`CM`), automático por defecto. Un comodín sin alias y un nombre que no es público (`localhost`, `nas.lan`) son siempre manuales. Los hosts de `PA` que no sirve ningún sitio siguen la misma regla, con `PCM` y `PCA`. El que es manual por su adaptador lo sigue siendo cuando `cfgA`, o `cfgPC`, lo vacía.

| Endpoint | Parámetros | Qué hace | Respuestas: 200, y 400 |
|---|---|---|---|
| `cfgAC` | `a`: `auto`, `manual` o vacío. `z`, si se envía: el e-mail para la autoridad, o vacío para ninguno. `t=1`: se aceptan sus condiciones. `b` | Pone el modo global, y olvida el elegido para cada sitio y para el panel. Con `a=manual` y `t=1`, `cfgM` puede elegir después el automático para algunos sitios. Con `a` vacío, solo cambia el e-mail | `"Automatic certificates: on. Save the configuration to keep it"`, `"Automatic certificates: off. Save the configuration to keep it"`, `"Automatic certificates: only in the sites that you choose. Save the configuration to keep it"`, `"E-mail of the automatic certificates saved"`; `"The terms of the certificate authority must be accepted (t=1)"`, `"Invalid value: auto, manual or nothing"`, o qué falla en el e-mail |
| `cfgM` | `s`, `d` y `a`: `auto`, `manual`, o vacío para no elegir ninguno. `b`, salvo con `a=auto` | Elige el modo de un sitio | `"Automatic certificate: on"`, `"Automatic certificate: off"`; `"No automatic certificate for \"<sitio>\": …"`, con el motivo |
| `cfgPM` | `a` y `b`, como en `cfgM` | Elige el de los hosts propios del panel | `"Panel certificate: auto"`, `"Panel certificate: manual"`; `"The panel has no host of its own that can have a certificate"` |
| `cfgN` | `s`, `d` y `a`: `0`, o `1` para intentar ya otra vez lo que falló | Dice cómo está el certificado de un sitio | `"Automatic certificate in use until <AAAA-MM-DD>"`; `"<nombre>: <motivo>. Next try: <AAAA-MM-DD HH:MM> UTC"`, con `"The certificate in use expires on <AAAA-MM-DD>, and it couldn't be renewed: "` delante si aún hay uno, `"The automatic certificates are off here"` |
| `cfgPN` | `a`, como en `cfgN` | Lo mismo con el del panel | Las mismas |

Mientras se pide, `cfgN` y `cfgPN` responden 202 `{"message":"Please wait, automatic certificate in process","status":"WAIT"}`: repita la petición con `a=0`. El panel lo hace cada 5 segundos.

| Clave de `.` | Valor |
|---|---|
| `CM` | `manual`, si es el modo global |
| `CE` | E-mail para la autoridad, si lo hay. No es el de Certbot (`E`, `PCE`) |
| `CT` | `1`, si se aceptaron sus condiciones |
| `PCM` | Modo elegido para los hosts propios del panel, si lo hay |
| `CAA` | `1` si el modo automático funciona: se aceptaron las condiciones. Solo en las consultas, como las siguientes |
| `CAH` | `0` si la dirección de HTTPS es solo de esta máquina |
| `CAU` | Página de la autoridad con sus condiciones |
| `PMM`, `PMS`, `PMU` | `MM`, `MS` y `MU` de los hosts propios del panel |

| `MS` | Significado | `MU` |
|---|---|---|
| `active` | Todos los nombres del sitio tienen un certificado | Día en que caduca |
| `working` | Se está pidiendo | Vacío |
| `waiting` | Le toca pronto | Vacío |
| `failed` | Algún nombre no lo tiene: `cfgN` dice por qué | Día del próximo intento |
| `ending` | Hay certificado, pero caduca pronto y no se pudo renovar: `cfgN` dice por qué | Día del próximo intento |
| Vacío | El modo es el manual | Vacío |

- **Los nombres** de un certificado son los de un dominio, sus subdominios y sus alias, con `www.<sitio>` si `cfgR` lo redirige: 100 como máximo, y los demás en otro. Los del panel tienen el suyo.
- **La validación** es HTTP-01 y, si falla, TLS-ALPN-01, que Turbo responde desde la memoria antes de los límites de peticiones. Un nombre que falla se deja fuera, y los demás reciben su certificado.
- **Lo que falla** se intenta otra vez a los 15 minutos, y a las 1, 3, 6, 12 y 24 horas; un nombre que no está en el DNS, cada 15 minutos. Si el certificado en uso está a punto de caducar, las esperas son más cortas. Cuando la autoridad dice que la cuenta ha pedido demasiados, no se pide nada nuevo en una hora; cuando lo dice de un dominio, solo espera ese.
- **La renovación** es cuando dice la autoridad (ARI, RFC 9773) o, si no lo dice, como en [§8.1].
- **Un certificado válido de una carpeta** va primero, hasta que le toca renovarse. Si el modo automático no puede sustituirlo, Certbot sigue renovando los que Turbo emitió con él.
- **Un sitio que vuelve al modo manual** sigue usando su certificado automático, si tiene `S`, hasta que caduca. Si no tenía un e-mail (`E`), recibe el de `CE`, con el que lo renueva Certbot; si cambia el modo a mano en `turbo.config`, escriba también `E`. Certbot no cubre sus alias ni su `www`: cuando caduca el automático, se sirven por HTTP.
- **El almacén** es `turbo.certificates/_auto`, en el directorio de sitios, o, en Windows como administrador, `C:\ProgramData\Turbo\web\_auto`. Tiene la cuenta, los certificados con sus claves y lo que falló. Salvo en ese último caso, una copia de la carpeta de sitios se lo lleva. Un Turbo que pasa a ejecutarse como administrador en Windows no usa el que tenía en el directorio de sitios: pide los certificados otra vez.

---

## 9. API de Gestión Física de Archivos (`hardUpload`)

`POST /admin:inside:hardUpload` sustituye toda la `@` de un sitio por los archivos enviados. Los escribe aparte, en `@.upload-<aleatorio>`, y cambia la carpeta de una vez: si algo falla, `@` queda como estaba. Las carpetas en las que los scripts pueden escribir ([§8.5]) también se sustituyen, y las que no vengan se crean vacías: lo que hayan guardado los scripts se pierde.

El cuerpo es `multipart/form-data`:

| Parámetro | Contenido |
|---|---|
| `s`, `d` | El sitio y el subdominio (vacío para el propio sitio), en la URL o en el cuerpo |
| `b` | La contraseña actual, solo en el cuerpo y antes del primer archivo |
| `f` | Un archivo, repetido para cada uno. La ruta de su `filename` se conserva sin su primera carpeta: `site/img/logo.png` es `@/img/logo.png` |

```bash
curl "http://localhost/admin:inside:hardUpload?s=example.com&d=" -H "ok: $TOKEN" --form-string "b=$PASSWORD" \
  -F "f=@index.html;filename=site/index.html" -F "f=@logo.png;filename=site/img/logo.png"
```

**Se descartan estos nombres**, en todos los sistemas:

- Los que salen de `@`: con `..`, absolutos o con `:`.
- Los que Windows trata de forma especial: terminados en `.` o en un espacio, dispositivos (`CON`, `NUL`, `COM1`…), `~` y un dígito, o con `<`, `>`, `"`, `|`, `?`, `*` o caracteres de control.
- Los de más de 255 bytes, o de 1024 en la ruta entera.
- Los que ya tomó un archivo o una carpeta de la subida. En Windows y macOS, `README.md` y `readme.md` son el mismo.

**Los límites:** `MBB` para el tamaño, con unos 600 bytes más por archivo; 10 000 partes; 64 KiB para los campos que van antes de los archivos; y `RT` para el tiempo en llegar. Para un sitio grande, suba `MBB` y `RT`.

| Código | Cuerpo | Cuándo |
|---|---|---|
| 200 | `"Data uploaded"` | Está hecho. Si se descartó alguno, `"Data uploaded. Discarded: <nombre>, <nombre>"` |
| 413 | `"Maximum body size exceeded"` | Pasa de `MBB` o de las 10 000 partes |
| 400 | `"The request took longer to arrive than \"Total request read\" (RT, 5s) allows: …"` | Pasa de `RT` |
| 400 | `"Missing data: the current password (b), before the files"`, `"The current password (b) must come before the files"` | La contraseña falta o llega tarde, o los campos que van antes de los archivos pasan de 64 KiB |
| 400 | `"Invalid parameters"` | El cuerpo está mal formado |
| 400 | `"No data"`, `"No valid file; nothing was changed. Discarded: …"` | No hay ningún archivo, o se descartaron todos |
| 400 | `"Site not found"`, `"The site is being deleted: nothing was replaced"`, `"The sites directory changed during the upload: nothing was replaced"` | El sitio ya no está |
| 400 | `"The public directory could not be replaced (open files?); nothing was changed"` | En Windows, hay un archivo de `@` abierto, tras esperar unos 10 segundos |
| 500 | `"Directory inaccessible"`, `"Error writing <archivo>; nothing was changed"` | No se puede escribir en la carpeta del sitio |
| 500 | `"The public directory could not be replaced, nor left as it was: what the site is missing is in <carpeta>. Put it back in @"` | El disco falló a medias. La carpeta es `@.previous-<aleatorio>` |

- Con un 413, un `RT` vencido o una contraseña errónea, la conexión se cierra sin leer el resto: un cliente que solo lee la respuesta al final puede encontrarla cortada.
- Una subida que espera se abandona si su cliente cierra la conexión, o si una posterior ocupa su lugar.
- Si Turbo se detiene mientras cambia las carpetas, el arranque siguiente vuelve a poner `@.previous-<aleatorio>`. Si hay además una `@`, solo avisa: antes de borrar la vieja, compruebe que no falta nada.

---

## 10. Estándar de Códigos de Respuesta HTTP de la API

El cuerpo de un 200 o de un 400 es un mensaje para mostrar al usuario, salvo en las consultas ([§4]). Un 429 y un 503 dicen en `Retry-After` cuántos segundos hay que esperar.

| Código | Cuándo |
|---|---|
| `200` | Hecho |
| `202` | Se está emitiendo un certificado ([§8.1], [§8.6]) |
| `400` | Parámetros que faltan, no válidos (`"Invalid parameters"`) o lentos (`RT`), un recurso que no está, o una contraseña actual errónea. También un `Host` no válido, o un destino que no empieza por `/` |
| `403` | Un login fallido ([§3.1]), o una petición con la cookie desde otro origen ([§1.2]) |
| `404` | La acción no existe, o el panel no responde ahí (`PA`) |
| `413` | El cuerpo pasa de `MBB`, de 10 MiB en un formulario o de 4 KiB en el login |
| `414`, `431` | La URI pasa de `MUB`, o las cabeceras de `MHB` ([§5]) |
| `429` | El cliente pasó sus límites ([§5]) o está denegado ([§7.1]), o hubo demasiados logins fallidos ([§3.1]) o contraseñas ([§1.2]) |
| `500` | Un error inesperado; en un sitio, un preprocesador o una expresión que falla, o un script que no se ejecuta porque los sitios no tienen usuarios ([§8.5]) |
| `502` | En un sitio, no se llega al backend de un [proxy](#proxies), o no responde como debe |
| `503` | El servidor pasó de `CGL`, una contraseña no se pudo comprobar a tiempo, un script no tuvo turno o sitio para su cuerpo, o un backend tiene todas las peticiones que permite `BR` ([§5]). En un sitio, también mientras se borra, si su archivo está y no se puede leer (el registro dice cuál), o en un script mientras se ponen los permisos del sitio |
| `504` | Un script tardó más que `WT`, o un backend calló durante `BT` |
| `508` | El backend de un proxy es el propio Turbo |

---

## Licencia

Turbo está bajo la GNU AGPL v3 o una licencia comercial, y `customNetHttp`, una copia modificada del `net/http` de Go, bajo la licencia BSD de 3 cláusulas. Véase el [README](./README.es.md#licencia).

Copyright (C) 2026 [OKZGN](https://okzgn.com)

[§1.2]: #12-cabeceras-y-seguridad
[§2.1]: #21-sustituciones-inmutables-fijas
[§3.1]: #31-iniciar-sesión-login
[§3.2]: #32-cerrar-sesión-logout
[§4]: #4-api-de-consulta-y-obtención-de-estado-data-retrieval
[§4.1]: #41-obtener-estado-global-del-servidor
[§4.2]: #42-obtener-lista-de-subdominios-de-un-sitio
[§4.3]: #43-obtener-datos-detallados-de-un-subdominio
[§5]: #5-api-de-configuración-general-setclave
[§6.2]: #62-eliminar-recursos-deltipo
[§6.3]: #63-expresiones-en-cabeceras-y-reescrituras
[§6.4]: #64-el-modo-dx-workers-que-turbo-mantiene
[§7.1]: #71-control-de-ips-denegadas
[§7.2]: #72-respuestas-a-códigos-http
[§7.3]: #73-reemplazo-global-de-caracteres-en-uris
[§8.1]: #81-detalle-operativo-emisión-de-certificados-cfgc
[§8.2]: #82-el-certificado-propio-del-panel-cfgpc
[§8.3]: #83-detalle-operativo-activación-ssl-en-caliente-cfgs
[§8.4]: #84-detalle-operativo-archivos-precomprimidos-cfgz
[§8.5]: #85-detalle-operativo-el-usuario-de-cada-sitio-cfgu-cfgk-cfgd
[§8.6]: #86-detalle-operativo-certificados-automáticos-cfgac-cfgm-cfgpm-cfgn-cfgpn
[§9]: #9-api-de-gestión-física-de-archivos-hardupload
