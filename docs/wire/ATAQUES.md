# Lo que se ha intentado contra nuestro motor

Son los 22 ataques de la parte 9 de `docs/plan/PROMPT_MOTOR_PROPIO_2026-12-27.md`, en [Ledger-Chat](https://github.com/ledgerchatapp/Ledger-Chat). Cada fila dice qué prueba lo intenta; las que empiezan por `test/` están en ese repositorio, con la app. Es una revisión nuestra: no sustituye a la de alguien de fuera. Al 2 de enero de 2027. **Esta es la única lista:** en Ledger-Chat solo hay un enlace a ella.

**De un vistazo:** los 22 están intentados: 20 aguantan en el motor y 2 se quedan a medias (W7 y W19). Con esos dos, sin una semana de prueba en móviles de verdad y sin nadie de fuera que lo haya leído, la puerta del 15 de enero **no está cumplida**.

**El W3 aguanta también en la app desde el 1 de enero de 2027.** Lleva dentro la llave pública del registro de cuentas (`NEXT_PUBLIC_WIRE_LOG_KEY`), y con el motor encendido no se construye una versión para ledgerchat.org sin ella. Lo prueba `test/wire/log.test.ts`. Como todo el motor, para la gente sigue apagado.

| # | Ataque | Estado | Dónde se prueba |
|---|---|---|---|
| W1 | El servidor mete un dispositivo suyo en un chat | Aguanta | `a_stranger_let_in_by_the_server_stops_everybody` |
| W2 | El servidor da una clave falsa de un contacto | Aguanta | `a_device_nobody_vouches_for_does_not_come_in` |
| W3 | El servidor enseña dispositivos distintos a cada persona | Aguanta con el registro de cuentas. No se deja entrar ni se escribe a nadie sin su prueba, y dos personas que se escriben descubren dos registros. Dos que no tienen a nadie en común, no (`WIRE_SPEC.md` §12) | `tests/log.rs`, `wire-log/tests/log.rs`, `a_device_that_was_taken_out_is_not_let_in_although_the_server_offers_it`, `test/wire/log.test.ts` |
| W4 | Dos cambios a la vez | Aguanta | El simulador, ley 5, y `two_new_devices_at_once` |
| W5 | Un cambio mal hecho | Aguanta. Quien no puede seguirlo vuelve a entrar solo | `a_broken_change_is_overcome`, `one_person_gives_hard_work` |
| W6 | Mandar sin permiso | Aguanta | `the_rules_change_only_by_who_may`, `an_admin_invites_and_a_member_does_not` |
| W7 | Callar, repetir o desordenar | **A medias.** Un hueco se ve, y lo repetido no sale. Si calla todo a partir de un punto, no se distingue del silencio | `a_message_kept_back_is_noticed`, `a_message_given_twice_is_seen_once` |
| W8 | Un expulsado que vuelve | Aguanta | `who_was_put_out_does_not_come_back`, `a_device_taken_out_does_not_come_back_with_the_copy` |
| W9 | Invitación caducada, de otro grupo o de otra persona | Aguanta | `coming_in_alone` |
| W10 | Papeles falsos en la puerta | Aguanta, 15 maneras | `bad_papers` |
| W11 | Agotar las claves o los dispositivos de alguien | Aguanta: uno solo coge 12 de 20, y siempre queda la de reserva | `the_keys_of_a_person_run_out`, `a_full_account_makes_room_from_the_new_device` |
| W12 | Mensajes enormes o sin sentido | Aguanta | `strangers_fill_the_memory`, `one_person_fills_the_memory`, `nobody_reads_the_answers`, `rubbish` |
| W13 | Copiar los ficheros del navegador | Aguanta. Quien se lleva el perfil entero, desbloqueado, sí puede leer, y la especificación lo dice (§11) | `engine/spike/store-run.mjs`, `test/wire/page` |
| W14 | Volver a una copia vieja del dispositivo | Aguanta | `an_old_copy_of_the_database_is_noticed` |
| W15 | Dos ventanas a la vez | Aguanta | `test/wire/tabs.test.ts` |
| W16 | Mensajes de control inventados | **Aguanta desde el 31 de diciembre.** Abrió dos fallos de la app, con cualquier motor (abajo). Los del propio motor no hacen nada ni se ven | `test/wire/attacks.test.ts`, `test/unit/chat/words.test.ts`, `made_up_messages_of_the_engine_are_nothing` |
| W17 | Una prueba G7 de otra persona, de otra red o para otro | Aguanta, con las claves y la firma de Aztec | `test/wire/attacks.test.ts` |
| W18 | Buscar a alguien en los registros | Aguanta | `the_log_says_who` |
| W19 | Deducir por tiempos y tamaños | **A medias.** Está escrito qué se deduce (§8). No se tapa | |
| W20 | Una pieza cambiada | Aguanta: versiones exactas, `cargo deny` y dos ordenadores que tienen que dar los mismos bytes, con la receta de la app (`infra/wire/browser.Dockerfile`) | `.github/workflows/engine.yml`, `wire-engine.yml` |
| W21 | El reloj del móvil un año mal | Aguanta desde hoy | `a_clock_that_is_wrong_by_a_year_does_not_leave_anybody_without_messages` |
| W22 | Tirar la web | **Aguanta un rato, y está medido.** Quien no pierde la conexión sigue hasta que el servidor la renueva, entre doce y catorce horas. Quien la pierde vuelve durante los diez minutos de su permiso; antes no volvía. Después, lo escrito espera y sale una vez. Abrir la app de cero con la web caída: sin probar | `test/wire/attacks.test.ts`, `test/unit/wire/held-token.test.ts`, `the_web_app_is_down` |

Además, de la auditoría: la base de datos que se corta o no deja escribir (V-24), cuarenta conexiones de una persona (V-18), una página ajena (V-06), el chat de otros (V-05) y un dispositivo retirado mientras está conectado (V-04).

## Lo que encontraron

Nadie usaba todavía el servidor. Todo está cerrado, con su prueba.

- **Un disco que no contestaba se tomaba por una llave que falta** (2-ene-2027). Si fallaba justo al leer las llaves para seguir un cambio del grupo, el motor borraba el grupo y volvía a entrar, y lo dicho entre medias podía perderse. OpenMLS esconde ese fallo del disco. Lo encontró `tests/stops.rs`, que para el disco en cada punto posible, uno por uno.
- **Un dispositivo robado y expulsado podía volver a un chat nuevo.** Si el servidor estaba de acuerdo con el ladrón, daba las claves de ese aparato a quien escribía a esa persona por primera vez. La prueba lo consigue sin el registro y no con él (31-dic-2026). Ya estaba escrito como «a medias»; ahora hay una prueba que lo hace.
- **Al cerrar eso apareció otra puerta.** El mismo aparato podía entrar solo en el chat y recibir lo que se escribiera antes de que nadie mirase el registro. Ahora los mensajes esperan (`a_device_that_was_taken_out_and_comes_in_by_itself_reads_nothing`).
- **Y si la app se cerraba en mal momento, dejaban de esperar.** Entre apuntar «ya está comprobado» y apuntar quién está fuera había un instante. Ahora lo primero es lo último que se escribe (`dying_while_it_learns_who_is_out_lets_nobody_read`).
- **Una petición de cobro podía cambiar de cantidad después de vista** (W16, 31-dic-2026, también en producción). De una edición solo se miraba de quién era y cuándo, y no qué cambiaba. Quien pedía 10 cUSDC podía convertir esa misma tarjeta en una de 100. El tope por pago, la pantalla de confirmación y la prueba G7 seguían en su sitio. También podía un «hola» volverse una señal y desaparecer sin la línea de «mensaje eliminado». Ahora solo se editan palabras, y solo en palabras (`lib/chat/words.ts`).
- **Mensajes normales que no llegaban a verse** (W16, 31-dic-2026, también en producción). La app buscaba textos de la red en medio de cualquier frase: «the old Telegram group is inactive», «I moved from Cursor» o «our API returns addedInboxes» se tiraban. Ahora se mira el mensaje entero.
- **Con la web caída, un cambio de wifi a datos dejaba sin chat** (W22, 31-dic-2026). Cada conexión pedía un permiso nuevo a la web, y se tiraba el que aún valía. La web sigue decidiendo: su «no» se obedece al momento. Una web que se queda colgada tampoco lo para ya: se la espera diez segundos.
- **Sesenta conexiones sin cuenta le hacían gastar 1,3 GB**, y la máquina de Fly tiene 512 MB. Ahora, nada: hasta que alguien dice quién es, solo puede mandar 24 KB.
- **Una sola persona podía hacer lo mismo** mandando a medias (1,7 GB), sin recoger lo que pedía (351 MB), abriendo 400 conexiones o pidiendo sin parar.
- **Un grupo de más de 51 dispositivos no podía escribir.** El aviso entre las dos máquinas no cabía en lo que admite PostgreSQL, que rechazaba todo. El simulador no lo veía: sus grupos son pequeños.
- **Un móvil con el año equivocado no podía entrar en grupos.** El servidor dice ahora la hora al saludar.
- **Un mensaje podía perderse** si se cortaba la conexión de un móvil justo al dejar sus claves, alguien cogía una y después se recuperaba una copia vieja del servidor: la misma clave se daba dos veces. Lo encontró el simulador en el mundo 471435, tras más de diez mil (`a_key_that_was_given_is_not_left_again_after_the_copy`).
- **A los 84 días, nadie podría haber añadido a un grupo a quien llevara ese tiempo sin que lo añadieran.** Sus claves caducan, y nada las cambiaba. Habría empezado en abril. Ahora se cambian cada 28 días (`keys_are_changed_long_before_their_date_and_the_old_ones_are_forgotten`).
- **Si el servidor contestaba «ahora no», los móviles repetían al instante**, todos a la vez. Ahora esperan, cada vez más.
- **Con la base de datos caída, se cortaba a todo el mundo cada medio segundo.** Ahora, una vez, cuando vuelve.

## Repetirlo

```bash
cd engine
WIRE_DATABASE_URL="host=127.0.0.1 user=postgres password=wire dbname=wire sslmode=disable" ./attack-the-server.sh
```

Los tres de la app (W16, W17 y W22), desde Ledger-Chat:

```bash
scripts/wire/source.sh && cd wire/engine && cargo build --release -p wire-app --features host && cargo build --release -p wire-sim --features door && cd ../..
npx vitest run test/wire/attacks.test.ts
```

También en cada cambio del motor, en GitHub: «Rules, attacks and simulations».
