# De quién dependemos

La meta es no depender de XMTP ni de ningún servicio que nos pueda apagar. Esto es lo que queda, sin adornos. «No dependemos de nadie» no es verdad y no se escribe en ningún sitio.

| Qué | De quién | Si desaparece mañana | Qué haría falta |
|---|---|---|---|
| **XMTP** | — | Nada. En este repositorio no hay ni un paquete, ni un servidor ni una línea suya | Hecho. En la app sigue: 2 paquetes en su `package.json` y otros 2 en el agente, hasta el día del paso |
| Cifrado de grupo | OpenMLS, biblioteca abierta (MIT) | Seguimos: la versión está fijada y su código se puede guardar aquí | No escribir uno propio. Un cifrado inventado es peor que una dependencia |
| 343 piezas de Rust, 220 de ellas en lo que llega al navegador | crates.io | Se sigue compilando sin red con una copia (`cargo vendor`) | `engine/on-our-own.sh` lo demuestra. Falta decidir dónde se guarda la copia |
| Compilador | Proyecto Rust | La imagen ya hecha sigue funcionando | Guardar la imagen del servidor en un registro nuestro |
| Máquinas | Fly.io hoy. Railway, en cuanto el operador lo cree (`infra/wire/README.md`) | Se levanta en otro sitio: es un contenedor y un PostgreSQL, y la app lo busca por un nombre nuestro, `wire.ledgerchat.org` | El paso de Fly.io a Railway es ese ensayo. **Sin hacer** |
| Base de datos | PostgreSQL, abierto | Nada | Hecho |
| Entrada | La web de Ledger Chat firma los tokens | Quien está dentro sigue entre 12 y 14 horas (W22). Nadie nuevo entra | Aceptado |
| Nombre y certificado | Dominio y autoridad de certificados | Hay que publicar otra dirección en la app | Aceptado |
| Tiendas y navegador | Apple, Google, Mozilla | — | No se puede evitar |

## Comprobarlo

```bash
cd engine
./on-our-own.sh
```

Falla si aparece un paquete o una dirección de XMTP, o una dependencia que no venga de crates.io con su huella. Después copia todas las piezas, **corta la red** y compila y prueba el motor y el servidor solo con lo que hay en el ordenador.
