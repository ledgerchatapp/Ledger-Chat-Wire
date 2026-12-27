# Motor propio de mensajes: por dónde va

Plan: `docs/plan/PROMPT_MOTOR_PROPIO_2026-12-27.md`. Código: `engine/`. **Nada de esto llega a la app:** ninguna página lo carga.
Revisión interna; no sustituye a una externa.

## Fases

| Fase | Estado | Prueba |
|---|---|---|
| F0 · ¿Se puede? | **En curso.** Tareas 1, 2 y 6; de la 4, lo que se puede medir en un ordenador | `.github/workflows/wire-engine.yml` |
| F1 a F12 | Sin empezar | |

### F0, tarea a tarea

| Tarea | Estado | Prueba |
|---|---|---|
| 1 · OpenMLS 0.10.0 con la suite `0x0011`, dos personas y un mensaje, en los tres navegadores | Chromium, Firefox y WebKit: ver «Números» | `engine/spike/run.mjs` |
| 2 · Los dos proveedores criptográficos | Los dos funcionan y se entienden entre sí | `engine/crates/wire-spike/tests/works.rs` |
| 3 · SQLite cifrado sobre OPFS | Sin empezar | |
| 4 · Medir | Hecho en ordenador. **Móvil real: sin verificar** | Abajo |
| 5 · Importar una base real del SDK 5.2 | Sin empezar | |
| 6 · Cómo se entrega el WebAssembly | Se compila en GitHub, dos veces y en dos ordenadores, y tienen que salir los mismos bytes. Railway no necesita Rust. Falta decidir cómo llega a la app | El trabajo «For the browser» |

## Números

27 de diciembre de 2026, Chrome 159 en un ordenador de dos núcleos. En un Worker, con la misma política de guiones que `/chat`.

| | `rustcrypto` | `libcrux` | Tope de F0 |
|---|---:|---:|---:|
| Peso en brotli | 360 KB | 415 KB | 4 MB (meta: 2 MB) |
| Cargar y abrir el primer chat | 64 ms | 75 ms | 3 s |
| Lo mismo, con el procesador seis veces más lento | 0,4 s | 0,5 s | 3 s |
| Escribir / leer un mensaje | 0,14 / 0,17 ms | 0,15 / 0,43 ms | |
| Lo mismo, seis veces más lento | 0,8 / 1,0 ms | 1,0 / 2,8 ms | |
| Crear un grupo de 50, seis veces más lento | 0,5 s | 1,1 s | |
| Memoria | 5 MB | 6 MB | |

**Lo que no lleva este peso:** SQLite, el índice de búsqueda, las reglas ni el historial. No es el tamaño final.

## Lo que ha salido por el camino

- **El plan tenía un fallo que habría dejado chats mudos.** Si «escribiendo» se cifra como un mensaje, al perder 1.001 seguidos no se abre ni el siguiente ni los que vienen detrás. Hay salida, y está probada: esas señales se cierran con una clave aparte. Se han escrito cien mil sin que el chat lo note (`engine/crates/wire-spike/tests/library_facts.rs`).
- **Quien está dentro puede fingir que otro está escribiendo**, porque esa clave es del grupo. Vale para «escribiendo» y para nada que importe. Hay que decirlo en `WIRE_SPEC.md`.
- **La ficha para entrar en un grupo va sin cifrar.** El servidor leería el nombre del grupo si lo pusiéramos ahí. Lo mismo, en ese fichero de pruebas.
- **OpenMLS deja entrar a quien diga llamarse Bruno.** Comprobarlo es nuestro, siempre.
- **No todo es MIT.** La pieza que abre las bienvenidas (`hpke-rs`) tiene licencia MPL-2.0. Se puede usar sin cambiarla, y hay que decir dónde está su código al publicar la app. `NOTICE` se cambia en F6, cuando llegue a la gente.

## Pido al operador

- **El proveedor.** Recomendación, abajo, cuando estén los números de Safari.
- Un iPhone y un Android para medir de verdad.
- Las decisiones O1 a O8 del plan, todas juntas, al cerrar F0.

## Cómo repetirlo

```bash
cd engine
cargo test --workspace --release -- --nocapture
node spike/run.mjs build
npm install --no-save playwright && npx playwright install chromium firefox webkit
BROWSER=webkit node spike/run.mjs
SLOW=6 node spike/run.mjs
```
