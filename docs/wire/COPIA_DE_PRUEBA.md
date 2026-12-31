# La copia de prueba

Para el operador. Es el paso 3 de `docs/wire/DIA_DEL_PASO.md`: la misma app en otra dirección, conectada a nuestro servidor de mensajes en fly.io. Sirve para probar con móviles de verdad sin tocar ledgerchat.org.

- Tiene su base de datos, su memoria y su gente. Nada de lo que se haga ahí llega a ledgerchat.org.
- Arriba, en todas las páginas, pone «Copia de prueba». Los buscadores no la muestran.
- No lleva ni un secreto de la app de verdad, salvo la llave `WIRE_JWT_PRIVATE_JWK`, por referencia y sin que nadie la vea.
- Una cuenta de ledgerchat.org no existe ahí: se entra de nuevo, con la misma cartera o con una passkey nueva. **Usa una cartera sin dinero.**

## Lo que se crea en Railway

En el proyecto de siempre, tres servicios:

| Servicio | Qué es |
|---|---|
| `Postgres-prueba` | Su base de datos, vacía |
| `Redis-prueba` | Su memoria |
| `ledger-chat-prueba` | La app, desde `main`, con el mismo `Dockerfile` |

Variables de `ledger-chat-prueba`, y ninguna más:

| Nombre | Valor |
|---|---|
| `LEDGER_TEST_COPY` | La dirección que le dé Railway, `https://….up.railway.app` |
| `NEXT_PUBLIC_WIRE` | `on` |
| `NEXT_PUBLIC_WIRE_URL` | `wss://ledgerchat-wire.fly.dev/` |
| `WIRE_JWT_PRIVATE_JWK` | `${{humanity-ledger.WIRE_JWT_PRIVATE_JWK}}` |
| `DATABASE_URL` | `${{Postgres-prueba.DATABASE_URL}}` |
| `REDIS_URL` | `${{Redis-prueba.REDIS_URL}}` |
| `NEXT_PUBLIC_CHAT_WITHOUT_DOCUMENT` | `on` |
| `NEXT_PUBLIC_HUMAN_GATE` | `1` |
| `PORT` | `3000` |

Los demás secretos los saca sola de la dirección de su base de datos (`start.sh`).

Las dos últimas son las de ledgerchat.org. **Sin ellas, desde el 1 de enero la copia pide el pasaporte** a quien entra con una wallet o con una llave nueva, y nadie llega al chat (`docs/audit/VERIFICATION_2026-12-30_COPIA_DE_PRUEBA.md`).

## Que el servidor la deje entrar

En tu ordenador, en la carpeta del repositorio y con la última versión:

```powershell
git pull
node scripts/wire/deploy.mjs --test-copy https://….up.railway.app
```

La próxima vez que se despliegue sin `--test-copy`, la copia deja de poder entrar.

## Probarla

**Sola, desde GitHub:** Actions › «Two people, live» › Run workflow, con la dirección de la copia. Dos personas nuevas entran, se escriben, se quedan sin red, cierran y vuelven, en Chromium, Firefox y el motor de Safari. Dice cuánto tarda cada mensaje por internet.

Esas dos personas son un programa, y la comprobación de presencia está para que un programa no pase. Por eso se lanza **antes** de dar la dirección a nadie, con la copia desplegada sin `NEXT_PUBLIC_HUMAN_GATE` y con `PERSONHOOD_REQUIRED=off`. Al acabar se deja como en la tabla. `PERSONHOOD_REQUIRED=off` **nunca** va en ledgerchat.org: apaga la comprobación de una persona, una cuenta.

**Con el iPhone y el Android**, cada uno con su cuenta:

1. Entrar. La app pide una firma más: «Let this device read and send my messages».
2. Escribirse. Fotos, una nota de voz, una respuesta, una reacción.
3. Un grupo, y una comunidad privada con un canal.
4. Una llamada de voz y otra de vídeo. **Antes,** en el relay (Railway, `RELAY_ALLOWED_ORIGINS`), añade la dirección de la copia detrás de `https://ledgerchat.org`, con una coma, y quítala al acabar. Sin eso el relay no la deja entrar y la app dice «Calling is reconnecting».
5. Poner el modo avión, escribir, quitarlo: el mensaje sale solo y una vez.
6. Cerrar la app a la fuerza y abrirla: está todo, sin firmar otra vez.
7. Bloquear a la otra persona y desbloquearla.

**El historial de antes**, que es lo que más importa el día del paso: apagar `NEXT_PUBLIC_WIRE` en la copia, entrar y escribir unos días por XMTP; encenderlo, y comprobar en el mismo móvil que llega entero. Después apagarlo otra vez: es el ensayo de volver atrás.

Los avisos con la app cerrada no se pueden probar ahí: la copia no tiene la clave de los avisos.

## Quitarla

Borrar los tres servicios en Railway y desplegar el servidor sin `--test-copy`. **Antes del día del paso**, además, el servidor empieza con la base de datos vacía: lo que quedó de las pruebas no hace falta.
