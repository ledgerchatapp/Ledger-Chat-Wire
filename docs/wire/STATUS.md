# Motor propio de mensajes: por dónde va

Plan: `docs/plan/PROMPT_MOTOR_PROPIO_2026-12-27.md`. Código: `engine/`. **Nada de esto llega a la app:** ninguna página lo carga.
Revisión interna; no sustituye a una externa.

## Fases

| Fase | Estado | Prueba |
|---|---|---|
| F0 · ¿Se puede? | **En curso.** Hechas la 1, la 2, la 3 y la 6; de la 4, lo que se puede medir en un ordenador. Falta la 5 | `.github/workflows/wire-engine.yml` |
| F1 en adelante | Los formatos, las reglas, el servidor y el motor de un dispositivo están en #925, de otra sesión | `docs/protocol/WIRE_SPEC.md`, `.github/workflows/wire.yml` |

### F0, tarea a tarea

| Tarea | Estado | Prueba |
|---|---|---|
| 1 · OpenMLS 0.10.0 con la suite `0x0011`, dos personas y un mensaje, en los tres navegadores | **Hecho** en Chromium 143, Firefox 144 y WebKit 26.0 | `engine/spike/run.mjs` |
| 2 · Los dos proveedores criptográficos | Los dos funcionan y se entienden entre sí | `engine/crates/wire-spike/tests/works.rs` |
| 3 · SQLite cifrado sobre OPFS | **Hecho** en Chrome 159, Firefox 144 y WebKit 26.0 | `engine/spike/store-run.mjs` |
| 4 · Medir | Hecho en ordenador. **Móvil real: sin verificar** | Abajo |
| 5 · Importar una base real del SDK 5.2 | Sin empezar | |
| 6 · Cómo se entrega el WebAssembly | Se compila en GitHub, dos veces y en dos ordenadores, y tienen que salir los mismos bytes. Railway no necesita Rust. Falta decidir cómo llega a la app | El trabajo «For the browser» |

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

## Lo que ha salido por el camino

- **El plan tenía un fallo que habría dejado chats mudos.** Si «escribiendo» se cifra como un mensaje, al perder 1.001 seguidos no se abre ni el siguiente ni los que vienen detrás. Hay salida, y está probada: esas señales se cierran con una clave aparte. Se han escrito cien mil sin que el chat lo note (`engine/crates/wire-spike/tests/library_facts.rs`).
- **Quien está dentro puede fingir que otro está escribiendo**, porque esa clave es del grupo. Vale para «escribiendo» y para nada que importe. Hay que decirlo en `WIRE_SPEC.md`.
- **La ficha para entrar en un grupo va sin cifrar.** El servidor leería el nombre del grupo si lo pusiéramos ahí. Lo mismo, en ese fichero de pruebas.
- **OpenMLS deja entrar a quien diga llamarse Bruno.** Comprobarlo es nuestro, siempre.
- **En una ventana privada de Safari no hay dónde guardar.** El navegador contesta «operation failed for an unknown transient reason». La app tiene que decirlo con palabras claras antes de entrar, y no dejar que parezca una avería.
- **Una clave de tamaño equivocado no da error.** Esa versión de SQLite3 Multiple Ciphers la toma por una contraseña y sigue. El tamaño lo comprobamos nosotros.
- **Solo cabe un SQLite.** OpenMLS trae su propio almacén (`openmls_sqlite_storage`), que pide una versión concreta. Usamos la misma, y así sus claves y nuestros mensajes se podrán guardar en una sola transacción. Todavía no lo hemos probado.
- **No todo es MIT.** La pieza que abre las bienvenidas (`hpke-rs`) tiene licencia MPL-2.0. Se puede usar sin cambiarla, y hay que decir dónde está su código al publicar la app. `NOTICE` se cambia en F6, cuando llegue a la gente.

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
