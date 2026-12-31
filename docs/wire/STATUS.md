# Motor propio de mensajes: por dónde va

> **Desde el 31 de diciembre de 2026 el motor vive aquí.** Las rutas `lib/…`, `test/wire`, `packages/…` y `docs/plan/…` de este documento son del repositorio Ledger-Chat, donde está la app.
>
> **Nuevo:** el registro de cuentas (`engine/crates/wire-log`, `docs/protocol/WIRE_SPEC.md` §12). El servidor lo lleva si tiene `WIRE_LOG_KEY`. El servidor desplegado y la app **no lo tienen todavía**.

Plan: `docs/plan/PROMPT_MOTOR_PROPIO_2026-12-27.md`. Código: `engine/`. **En la app está detrás de un interruptor apagado** (`NEXT_PUBLIC_WIRE`): hoy nadie lo usa.
Revisión interna; no sustituye a una externa.

## Fases

| Fase | Estado | Prueba |
|---|---|---|
| F0 · ¿Se puede? | **Hecha**, menos medir en un móvil real | `.github/workflows/wire-engine.yml` |
| F1 · Formatos y especificación | **Hecha** (#925). Falta que alguien de fuera la lea | `docs/protocol/WIRE_SPEC.md` |
| F2 · Núcleo y simulador | **Hecha** (#925). Un millón de mensajes simulados: pendiente de la pasada de la noche | `engine/crates/wire-core`, `engine/crates/wire-sim`, `.github/workflows/wire.yml` |
| F3 · Servidor | **Hecha y desplegada por el operador el 28 de diciembre** (`wss://ledgerchat-wire.fly.dev/`). Funciona sobre PostgreSQL y aguanta que maten a uno de dos, 10.000 conexiones y quince ataques. Una copia se ha restaurado y comparado. Si se restaura una copia vieja, los móviles lo notan y vuelven a enviar lo que falta | `engine/crates/wire-server`, `engine/kill-a-server.sh`, `engine/attack-the-server.sh`, `infra/wire/`, `wire-load` |
| F4 y F6 · La app | **Escrita y apagada.** El chat, los grupos y las comunidades funcionan sobre nuestro motor sin cambiar sus pantallas. Dos personas hablan en la app compilada como en producción, con el servidor real. El agente del ordenador también, y cambia de red solo. Falta probarla en móviles | `lib/wire/`, `test/wire/`, `scripts/wire/two-people.mjs`, `packages/ledgerchat-agent/src/wire/` |
| F5 · Grupos y comunidades | **En curso.** Hechas las comunidades cifradas de hoy. El cambio de cifrado está ensayado con la librería, no en el motor. Faltan entrar con un enlace sin que haya nadie, y «escribiendo» y llamadas con su clave aparte | `test/wire/communities.test.ts`, `engine/crates/wire-spike/tests/library_facts.rs` |
| F7 · Historial antiguo | **Hecha.** Los grupos y los canales continúan. La copia antigua, que no está cifrada, se borra con un botón en Ajustes › Almacenamiento | `lib/wire/import/`, `scripts/wire/old-history.mjs`, `test/wire/old.test.ts` |
| F8 · Romperlo | **En curso.** De 22 ataques, 18 aguantan, 3 a medias y 1 sin probar | `docs/wire/ATAQUES.md` |
| F9 · Ensayo | **Preparada**, sin crear: la copia de prueba de la app | `docs/wire/COPIA_DE_PRUEBA.md` |
| F10 y F11 | Sin empezar. La guía del día está en `docs/wire/DIA_DEL_PASO.md`. Los 67 textos de la app que nombran a XMTP ya tienen su pareja y cambian solos con el interruptor (`lib/i18n/network.ts`). Faltan la documentación (118 textos, algunos legales), y unas veinte frases sueltas de la portada y de `/trust` | |

### F0, tarea a tarea

| Tarea | Estado | Prueba |
|---|---|---|
| 1 · OpenMLS 0.10.0 con la suite `0x0011`, dos personas y un mensaje, en los tres navegadores | **Hecho** en Chromium 143, Firefox 144 y WebKit 26.0 | `engine/spike/run.mjs` |
| 2 · Los dos proveedores criptográficos | Los dos funcionan y se entienden entre sí | `engine/crates/wire-spike/tests/works.rs` |
| 3 · SQLite cifrado sobre OPFS | **Hecho** en Chrome 159, Firefox 144 y WebKit 26.0 | `engine/spike/store-run.mjs` |
| 4 · Medir | Hecho en ordenador. **Móvil real: sin verificar** | Abajo |
| 5 · Importar una base real del SDK 5.2 | **Hecho** en Chrome y en WebKit | `scripts/wire/old-history.mjs` |
| 6 · Cómo se entrega el WebAssembly | Se compila en GitHub, dos veces y en dos ordenadores, y tienen que salir los mismos bytes. Llega a la app sin binarios en el repositorio: su imagen lo compila del mismo código, solo con el interruptor encendido (`Dockerfile`) | El trabajo «For the browser» |

## Números

### El cifrado

27 de diciembre de 2026, en los ordenadores de GitHub, en un Worker y con la misma política de guiones que `/chat`. La última columna es Chromium con el procesador seis veces más lento, como un móvil modesto; no sustituye a un móvil.

| `rustcrypto` | Chromium 143 | Firefox 144 | WebKit 26.0 | Seis veces más lento |
|---|---:|---:|---:|---:|
| Cargar y abrir el primer chat | 44 ms | 65 ms | 72 ms | 222 ms |
| Escribir / leer un mensaje | 0,11 / 0,14 ms | 0,52 / 0,60 ms | 0,14 / 0,17 ms | 0,66 / 0,84 ms |
| Crear un grupo de 50 | 72 ms | 335 ms | 112 ms | 451 ms |

| `libcrux` | Chromium 143 | Firefox 144 | WebKit 26.0 | Seis veces más lento |
|---|---:|---:|---:|---:|
| Cargar y abrir el primer chat | 56 ms | 84 ms | 108 ms | 287 ms |
| Escribir / leer un mensaje | 0,12 / 0,33 ms | 0,65 / 1,86 ms | 0,16 / 0,35 ms | 0,76 / 2,12 ms |
| Crear un grupo de 50 | 143 ms | 770 ms | 201 ms | 893 ms |

### El historial

SQLite 3.54.0 con SQLite3 Multiple Ciphers 2.6.1 (ChaCha20-Poly1305), en los ficheros privados del navegador. Chrome 159, en un ordenador de dos núcleos.

| | 20.000 mensajes | 100.000 mensajes |
|---|---:|---:|
| Abrir | 55 ms | 47 ms |
| Los últimos 50 de un chat | 1,0 ms | 0,9 ms |
| Guardar de uno en uno, con la seguridad al máximo | 6,2 ms | 6,1 ms |
| Guardar en grupos de 500, cada uno | 0,1 ms | 0,25 ms |

### El peso

| Brotli | |
|---|---:|
| Cifrado, `rustcrypto` / `libcrux` | 360 / 415 KB |
| Historial | 449 KB |
| **Juntos, el que más pesa** | **864 KB** (tope 4 MB; meta 2 MB) |

Son dos ficheros. En uno solo pesarían algo menos. Faltan las reglas del grupo, la búsqueda y la entrega.

### Lo que aguanta el historial

- En los ficheros no aparece el texto, ni el nombre de la tabla, ni la cabecera de SQLite. La misma búsqueda sí encuentra las tres cosas cuando no hay clave.
- Con otra clave, sin clave o con una corta no se abre, y no se estropea.
- Una segunda pestaña no puede abrirlo a la vez, y la primera sigue. La app necesitará que una pestaña mande.
- Si alguien cambia un solo byte del disco, se nota.
- Con el navegador entero matado mientras escribía, ningún mensaje dado por guardado se ha perdido: 4.170 en 40 cortes en Chrome, 579 en 20 cortes en Firefox y 6.846 en 20 cortes en WebKit. La prueba sabe fallar: si el programa dice «guardado» antes de guardar, la detecta.

En los ordenadores de GitHub, guardar un mensaje cuesta 24 ms en Firefox 144 y 0,8 ms en WebKit 26.0; abrir el historial, 60 y 28 ms.

**Sin verificar:** un móvil, un corte de luz y un disco lleno. WebKit en un Mac no es Safari en un iPhone.

### El servidor

27 de diciembre de 2026. Dos núcleos con todo dentro: PostgreSQL 16, el servidor y los dispositivos. Cada mensaje se cuenta como llegado cuando está guardado en el otro lado.

| | Mensajes | Por segundo | Mediana | 95 de cada 100 | 99 de cada 100 |
|---|---:|---:|---:|---:|---:|
| 50 dispositivos | 3.000 | 50 | 17 ms | 32 ms | 58 ms |
| 200 dispositivos | 6.000 | 100 | 26 ms | 88 ms | 218 ms |
| 80 dispositivos, y muere uno de los dos servidores | 4.800 | 154 | 18 ms | 45 ms | 143 ms |

En las tres, todos los mensajes llegaron una vez y en orden. En la tercera hubo 87 reconexiones.

Con mucha gente conectada, el mismo día y en la misma máquina de dos núcleos:

| | Mensajes | Por segundo | Mediana | 95 de cada 100 | 99 de cada 100 | Memoria del servidor |
|---|---:|---:|---:|---:|---:|---:|
| 10.000 dispositivos quietos y 200 que hablan | 6.000 | 69 | 24 ms | 84 ms | 171 ms | 114 MB |
| 1.000 dispositivos que hablan todos | 10.000 | 104 | 782 ms | 2.275 ms | 2.877 ms | 150 MB |

- **Cada conexión ocupaba 133 KB, y ahora 9.** La librería reserva 128 KB para leer de cada una. Con 10.000 conexiones eran 1.336 MB, y la máquina prevista en Fly tiene 512: se habría quedado sin memoria hacia las 3.700. Lo encontró esta medida.
- Si el servidor muere con los 10.000 dentro, todos están de vuelta en menos de cuatro segundos desde que arranca otro.
- En la segunda fila el límite es quien mide: los mil dispositivos cifran de verdad en los mismos dos núcleos. Con 4.000 así, la herramienta no da abasto y la prueba no termina, con el servidor al 11 % de un núcleo. No dice nada del servidor.
- **Sin medir:** la máquina de Fly (un núcleo compartido) y la red de verdad.

Se repite con `wire-load` (`engine/crates/wire-sim/src/load.rs`).

### En la página, con el código de la app

En los ordenadores de GitHub, con el servicio real detrás. Varias ventanas, conexiones que se cortan y el navegador cerrado de golpe.

| | Chromium 143 | Firefox 144 |
|---|---:|---:|
| Entrar por primera vez, con su firma | 258 ms | 364 ms |
| Cada mensaje, hasta que lo tiene el servidor | 14 ms | 52 ms |
| Abrir una segunda ventana | 9 ms | 27 ms |
| Volver a abrir otro día, sin firmar | 126 ms | 213 ms |

En WebKit 26.0 también pasa.

El texto no aparece en los ficheros y la llave no se puede sacar del navegador.

### Dos personas en la app de verdad

La app compilada como en producción, con el interruptor encendido, su PostgreSQL, nuestro servidor y dos carteras que firman. Entran, se escriben, se corta la red, se cierra y se abre. Todo aparece una vez y en orden, sin volver a firmar, y con la marca de «leído». Volver a abrir la app con todo a la vista: 2,5 segundos. La consola no nombra a XMTP. Es el trabajo «Two people in the app».

### El agente del ordenador

Usa el mismo motor que la app, dentro de Node y sobre el disco. Conserva su dirección. Con el servicio real: escribe a su dueño, oye la respuesta, recibe lo que llegó mientras estaba cerrado, y si no hay red guarda el mensaje y sale solo. Lo que dice otra persona no cuenta como del dueño. Revocado, deja de escribir.

Pregunta a la web en qué red está el chat, al arrancar y cada quince minutos. El día del paso cambia solo, y si se vuelve atrás, vuelve también (`test/wire/agent.test.ts`, `packages/ledgerchat-agent/test/wire.test.js`).

### El historial antiguo

Personas inventadas se escriben con el SDK de hoy en un navegador real, y nuestro lector lee los ficheros que quedan. Sale lo mismo que lee el propio SDK, mensaje a mensaje: texto, autor, hora y nombre. Los ficheros quedan iguales, byte a byte.

| | Chrome 159, dos núcleos | WebKit 26.0 |
|---|---:|---:|
| 2.568 mensajes, 223 MB | 5,9 s | 0,6 s |
| La pausa más larga | 42 ms | 48 ms |
| Cortes a media escritura, y mensajes perdidos | 4 y 0 | 12 y 0 |

Llega por partes sin parar el chat. Si la app se cierra, sigue por donde iba. Lo que nunca salió aparece como no enviado. De un fichero estropeado se guarda lo que se puede leer.

### El simulador

Red que pierde y repite, programas que mueren a mitad de una escritura y discos que fallan. 1.200 mundos con el código de este cambio: 75.774 mensajes, 203.536 entregas y 23.144 muertes. Ninguno perdido, ninguno repetido.

### Si se restaura una copia vieja del servidor

Es el caso V-15 de la auditoría, que «casi nunca se prueba»: los móviles van por delante del servidor y él no lo sabe. Antes, los mensajes de esas horas se habrían perdido sin aviso, y quien hubiera sido expulsado ese día habría vuelto a leer.

Ahora cada dispositivo lo nota, averigua hasta dónde llega la copia, vuelve a enviar lo suyo y arregla el grupo. Mientras haya dentro alguien a quien vio salir, no dice nada.

Simulado en uno de cada dos mundos con el código de hoy: 9.000 mundos, 4.734 restauraciones, 344.453 mensajes y ninguno perdido de los que alguien conservaba. Con PostgreSQL de verdad, 120 mundos y 66 restauraciones. Hay cuatro pruebas directas en `engine/crates/wire-sim/tests/attacks.rs`.

**Lo que no se salva:** lo que otros escriban, en los minutos que tarde en volver un dispositivo que había perdido un cambio del grupo. Ese dispositivo lo dice.

## Lo que ha salido por el camino

- **Una marca de «leído» se perdía al volver a abrir un chat.** Pasaba con cualquier motor. Lo enseñó la prueba de las dos personas.
- **Cerrar sesión habría destruido los mensajes.** El cierre borra las bases que no conoce, y la llave nueva no estaba en la lista. Cada entrada habría gastado uno de los diez dispositivos. Lo encontró un test que ya existía (#946).
- **Un chat privado podía perderse** si dos personas lo abrían a la vez y justo entonces se restauraba una copia del servidor. Lo encontró el simulador tras 4.588 mundos (`a_chat_that_was_about_to_be_joined_is_opened_again`).
- **Una invitación se tiraba sin comprobar que era del mismo grupo.** Tras una restauración, quien la tiraba perdía lo escrito hasta que volvía a entrar. Ahora pregunta antes.
- **El simulador también se equivocaba.** Dos avisos eran del juez: contaba una expulsión que nunca salió de un aparato retirado, y no contaba una invitación que sí se había guardado.
- **Quien es dueño de un canal podía salirse de él sin querer** (semilla 520058, 28-dic-2026). Lo pedía un segundo móvil suyo que aún no estaba dentro y no sabía de quién era el canal. Los demás lo sacaban, y lo que tenía pendiente, como echar a alguien, no se hacía. Ahora no se sale: lo impiden su aparato, los demás y el servidor.
- **Quien entró con una invitación podía quedarse fuera** si el servidor volvía a una copia anterior al canal y quien lo abría otra vez no sabía de esa persona (semilla 501882). Ahora lo busca durante un mes con la misma invitación.
- **Un segundo móvil podía quedarse fuera de un grupo hasta volver a conectarse** (semilla 3001500, ya pasaba antes). Tras volver el servidor atrás no lo dejaban entrar, y cuando otro aparato de la misma persona entraba, no lo intentaba otra vez. Ahora sí.
- **Un chat privado podía perderse** si el servidor volvía atrás justo cuando un aparato entraba en él (semilla 361521). Ahora pregunta otra vez y, si nadie lo tiene, lo abre. Lo mismo para quien aún no había usado su invitación.
- **Dejar entrar a un móvil sin claves buenas se daba por hecho.** Ahora se deja para más tarde.

- **Cualquiera de un grupo podía echar a otro un momento, y hacerle perder mensajes.** OpenMLS llama «propio» a todo sobre que dice venir de este dispositivo, y eso va cerrado con una clave que tiene el grupo entero. Bastaba volver a subir un sobre ajeno: su autor tomaba su memoria por una copia vieja y salía. Cerrado, con su prueba (`nobody_puts_another_out_with_a_copy_of_their_words`). No llegó a nadie: el motor no está en la app.
- **Dos dispositivos nuevos a la vez** dejaban a uno fuera para siempre. Ahora la persona firma otra vez y sigue, sin perder nada (`two_new_devices_at_once`).

- **El plan tenía un fallo que habría dejado chats mudos.** Si «escribiendo» se cifra como un mensaje, al perder 1.001 seguidos no se abre ni el siguiente ni los que vienen detrás. Hay salida, y está probada: esas señales se cierran con una clave aparte. Se han escrito cien mil sin que el chat lo note (`engine/crates/wire-spike/tests/library_facts.rs`).
- **Quien está dentro puede fingir que otro está escribiendo**, porque esa clave es del grupo. Vale para «escribiendo» y para nada que importe. Hay que decirlo en `WIRE_SPEC.md`.
- **La ficha para entrar en un grupo va sin cifrar.** El servidor leería el nombre del grupo si lo pusiéramos ahí. Lo mismo, en ese fichero de pruebas.
- **OpenMLS deja entrar a quien diga llamarse Bruno.** Comprobarlo es nuestro, siempre.
- **En una ventana privada de Safari no hay dónde guardar.** El navegador contesta «operation failed for an unknown transient reason». La app tiene que decirlo con palabras claras antes de entrar, y no dejar que parezca una avería.
- **Una clave de tamaño equivocado no da error.** Esa versión de SQLite3 Multiple Ciphers la toma por una contraseña y sigue. El tamaño lo comprobamos nosotros.
- **Solo cabe un SQLite.** OpenMLS trae su propio almacén (`openmls_sqlite_storage`), que pide una versión concreta. Usamos la misma, y así sus claves y nuestros mensajes se podrán guardar en una sola transacción. Todavía no lo hemos probado.
- **No todo es MIT.** La pieza que abre las bienvenidas (`hpke-rs`) tiene licencia MPL-2.0. Se puede usar sin cambiarla, y hay que decir dónde está su código al publicar la app. `NOTICE` ya lo dice, y Ajustes › Acerca de lista las 220 piezas del motor cuando la versión lo lleva (`engine/licenses.json`).

## Pido al operador

- **El proveedor (decisión tuya).** Los dos funcionan en Safari, así que decide el segundo criterio del plan, la verificación formal, y ahí gana `libcrux`. Cuesta 55 KB más y tarda el doble en leer, 2 ms en el caso lento.
  - **Ese criterio vale menos de lo que parece.** En febrero de 2026 se publicaron fallos en `libcrux` y en `hpke-rs`, en partes que la demostración no cubría o cubría mal ([artículo](https://eprint.iacr.org/2026/192), [respuesta de sus autores](https://cryspen.com/post/strengths-and-limitations/)). `hpke-rs` lo usan los dos proveedores. Las versiones que tenemos no tienen avisos abiertos (`cargo deny`, 27 de diciembre).
  - Los dos se entienden entre sí. Pasar de uno a otro con datos ya guardados no está probado, así que conviene elegir antes de F2.
- Un iPhone y un Android para medir de verdad.
- Las decisiones O1 a O8 del plan, todas juntas, al cerrar F0.

## Cómo repetirlo

```bash
cd engine
cargo test --workspace --release -- --nocapture
node spike/run.mjs build && node spike/store-run.mjs build
npm install --no-save playwright && npx playwright install chromium firefox webkit
BROWSER=webkit node spike/run.mjs
SLOW=6 node spike/run.mjs
```
