# El día que el chat pasa a nuestra red

Para el operador. Plan completo: `docs/plan/PROMPT_MOTOR_PROPIO_2026-12-27.md`, fases F8 a F11. Hasta que se haga el paso 5, nadie nota nada.

XMTP cierra su red el **1 de febrero de 2027**. El servidor de XMTP en fly.io se queda como plan B hasta el **15 de enero**.

## Antes, en este orden

1. **Desplegar el servidor.** En la carpeta del repositorio: `node scripts/wire/deploy.mjs`. Dice qué va a crear y cuánto cuesta, y no hace nada hasta que escribes SI. Unos 13 $ al mes para probar. Antes del paso 5 hay que subir la base de datos al plan Basic, y serán unos 50 $. **Hecho el 28 de diciembre de 2026.** La misma orden pone cada versión nueva.
2. **La llave en Railway.** `WIRE_JWT_PRIVATE_JWK`, con el contenido de `private.jwk.json`. Después borra ese fichero. Con esto solo, la app sigue en XMTP. **Hecho el 28 de diciembre de 2026.**
3. **Una copia de prueba.** Otra app con el interruptor encendido, conectada a nuestro servidor: `docs/wire/COPIA_DE_PRUEBA.md`.
4. **Probarlo con móviles de verdad**, un iPhone y un Android, con una cuenta que tenga historial: entrar, ver los mensajes de antes, escribir a otra persona, cerrar la app a la fuerza y volver.

## ¿Seguimos? El 15 de enero

| Pregunta | Tiene que ser |
|---|---|
| ¿«Message engine» está en verde en `main`? | Sí, en los tres navegadores |
| ¿El entorno de prueba lleva una semana sin perder un mensaje? | Sí |
| ¿El historial llegó entero en el iPhone y en el Android? | Sí |
| ¿Está la base de datos en el plan Basic, con copias de diez días? | Sí |
| ¿Se ha restaurado una copia de la base de datos de verdad? | Sí, con `infra/wire/restore-drill.sh` |
| ¿Cuántas cuentas entran con una cartera que es un contrato? | Contadas, y avisadas. Hoy no pueden entrar |
| ¿Se han intentado los 22 ataques de `ATAQUES.md`, sin ninguno crítico ni alto abierto? | Sí. Es la puerta de la Parte 10 del plan, y al 28 de diciembre no se cumple |
| ¿Ha leído el cifrado alguien de fuera (decisión O6)? | Sí. Si no da tiempo, el operador lo decide por escrito y la app lo dice |

Con un «no», el chat se queda en XMTP y se prepara el plan B: el servidor de XMTP en fly.io.

**Ojo con las fechas.** Una semana sin perder un mensaje antes del 15 exige tener la copia de prueba en marcha el **8 de enero** como tarde. Y si el plan B se empieza el 15, quedan 17 días para lo que le falta (las fases F3 a F7 de `docs/plan/PROMPT_XMTP_PROPIO_2026-12-24.md`), que ninguna pantalla usa todavía. O alguien lo prepara desde ahora, o no hay plan B: lo decide el operador esta semana.

## El paso

5. En Railway, `NEXT_PUBLIC_WIRE=on` y `NEXT_PUBLIC_WIRE_URL=wss://…`, y desplegar. Cambia para todos a la vez: las dos redes no se hablan entre sí.
6. Cada persona, al abrir, firma una vez y sus mensajes de antes van llegando. Quien no abra la app sigue en la red antigua y no recibe lo nuevo. **Avísalo días antes.**
   **Hueco sin cerrar:** con el motor nuevo no arranca nada de XMTP, y el lector del historial solo lee lo que ya está en el navegador. Lo que alguien haya recibido en la red antigua sin abrir la app antes del paso no llega nunca. Entre el paso y el 1 de febrero todavía se podría ir a buscar una última vez; hoy nadie lo hace.
7. Los agentes del ordenador cambian solos en quince minutos, si tienen la versión 3.4.0 o posterior.

Mira durante la primera hora `wire_connected_devices`, `wire_refused_total` y `wire_busy_total`.

## Volver atrás

Quitar las dos variables y desplegar. Los mensajes de antes siguen en cada navegador, salvo en el de quien haya borrado la copia antigua en Ajustes. Lo escrito en nuestra red **no** pasa a la otra. Desde el 1 de febrero ya no se puede volver.
