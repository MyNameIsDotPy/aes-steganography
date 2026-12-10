# Demo: canal interceptado ("man in the middle") simulado

Esta demo muestra **qué puede sacar un tercero que intercepta la imagen** según cómo se haya escondido el mensaje:

| Modo (`--mode`) | Cifrado | Permutación | Escritura del bit | Qué consigue el espía |
|---|---|---|---|---|
| `plain` | no | no (en orden) | reemplazo LSB | **Lee el mensaje** directamente |
| `sequential` | AES-256-GCM | no (en orden) | reemplazo LSB | No lo lee, pero **detecta** que hay algo (chi-cuadrado, RS) |
| `ours` (formato v1) | AES-256-GCM | sí (Fisher-Yates con AES-CTR) | LSB matching (±1) | **Ni lo lee ni lo detecta** |

> **Es una simulación, no un ataque de red real.** El emisor está configurado para enviar a través del PC "espía", que hace de *nodo comprometido* del canal: recibe la imagen, guarda una copia, la analiza y la reenvía al receptor. No se suplanta ni se intercepta tráfico de nadie; los tres equipos son nuestros y participan a sabiendas. Lo que importa en la exposición es el **esteganálisis** que el espía puede hacer con la copia.

---

## 1. Los tres papeles

```
   PC A: EMISOR                PC C: ESPÍA (nodo intermedio)             PC B: RECEPTOR
 ┌──────────────┐  imagen   ┌───────────────────────────────┐  imagen  ┌──────────────┐
 │ send         │ ────────► │ relay                         │ ───────► │ receive      │
 │ esconde y    │  TCP 9000 │ 1. guarda copia               │ TCP 9000 │ revela con   │
 │ envía        │           │ 2. analiza sin contraseña     │          │ la contraseña│
 └──────────────┘           │ 3. (opcional) altera la imagen│          └──────────────┘
                            │ 4. reenvía                    │
                            └───────────────────────────────┘
```

- **Emisor (A)** y **receptor (B)** comparten una contraseña acordada de antemano (fuera del canal).
- **Espía (C)** no conoce la contraseña. Solo tiene la imagen y, como mucho, un diccionario de contraseñas comunes.

Los comandos nuevos del programa:

| Comando | Quién lo usa | Qué hace |
|---|---|---|
| `send` | A | Esconde un mensaje con el `--mode` elegido y envía el PNG por TCP |
| `relay` | C | Escucha, guarda copia de cada imagen, imprime el análisis, dibuja el plano LSB y reenvía |
| `receive` | B | Escucha, guarda cada imagen y la revela con la contraseña |
| `spy` | cualquiera | El mismo análisis del espía, sobre un PNG suelto (sin red) |

---

## 2. Preparación (hacer antes de la clase)

### 2.1 Compilar

En un PC con Rust, desde la raíz del repositorio:

```powershell
git switch feat/mitm-demo     # o main, cuando esté mergeado
cargo build --release
```

El ejecutable queda en `target\release\aes-steganography.exe`. **No hace falta instalar Rust en los otros PCs**: copia a una memoria USB (o por Drive) esta carpeta y pásala a los tres equipos:

```
demo-clase\
  aes-steganography.exe     ← de target\release\
  portada.png               ← de demo\
  mensaje_largo.txt         ← de demo\
  diccionario.txt           ← de demo\
```

(Si algún PC es Linux/macOS, compila ahí con `cargo build --release`; el programa es el mismo.)

En todos los comandos de abajo se asume que la terminal (PowerShell) está **dentro de esa carpeta**. En PowerShell el ejecutable se llama con `.\`:

```powershell
cd C:\ruta\a\demo-clase
.\aes-steganography.exe --help
```

### 2.2 Red: el hotspot del celular

1. Activa el punto de acceso del celular y conecta **los tres PCs** a esa red.
2. En cada PC, averigua su IP:
   ```powershell
   ipconfig
   ```
   Busca el adaptador **Wi-Fi** → `Dirección IPv4`, por ejemplo `192.168.43.20`. Anota:
   - IP del **espía (C)**: `IP_ESPIA`
   - IP del **receptor (B)**: `IP_RECEPTOR`
3. Comprueba que se ven entre sí (desde A y desde C):
   ```powershell
   ping IP_ESPIA
   ping IP_RECEPTOR
   ```
   > Algunos celulares aíslan a los clientes del hotspot ("AP isolation") y el ping falla. Si pasa, busca esa opción en los ajustes del hotspot, o usa como red el hotspot de uno de los portátiles (Windows: *Configuración → Red e Internet → Zona con cobertura inalámbrica móvil*). El ping de Windows también puede estar bloqueado por el firewall aunque el TCP funcione: lo definitivo es la prueba del paso 3.

### 2.3 Firewall de Windows (en C y en B)

C y B **reciben** conexiones en el puerto 9000. La primera vez que corras `relay` o `receive`, Windows preguntará si permites el acceso: marca **redes privadas y públicas** y acepta. Si no aparece el diálogo o la conexión falla, abre PowerShell **como administrador** y ejecuta:

```powershell
New-NetFirewallRule -DisplayName "Demo stego 9000" -Direction Inbound -Protocol TCP -LocalPort 9000 -Action Allow
```

Al terminar la clase, quítala:

```powershell
Remove-NetFirewallRule -DisplayName "Demo stego 9000"
```

### 2.4 Contraseñas para la demo

- Contraseña **fuerte** (la "buena"): por ejemplo `Kq7#vz!e-2026`.
- Contraseña **débil** (para mostrar el ataque de diccionario): `123456`, que está en `diccionario.txt`.

El programa la pide por teclado (dos veces en el emisor). Para no teclearla en vivo puedes ponerla en una variable de entorno de esa terminal:

```powershell
$env:STEGO_PASSWORD = 'Kq7#vz!e-2026'
```

y para quitarla: `Remove-Item Env:STEGO_PASSWORD`.

---

## 3. La demo, paso a paso

### Paso 0 — Arrancar receptor y espía

**PC B (receptor)**, deja esta terminal abierta y visible:

```powershell
$env:STEGO_PASSWORD = 'Kq7#vz!e-2026'
.\aes-steganography.exe receive
```
```
[receptor] escuchando en 0.0.0.0:9000
```

**PC C (espía)**, también abierta y visible (idealmente proyectada):

```powershell
.\aes-steganography.exe relay --forward IP_RECEPTOR:9000 --wordlist diccionario.txt
```
```
[espía] nodo intermedio en 0.0.0.0:9000, reenvía a IP_RECEPTOR:9000
```

Las imágenes interceptadas se guardan en `interceptadas\` (en C) y las recibidas en `recibidas\` (en B).

Todos los `send` del emisor van a `IP_ESPIA:9000`, nunca directo al receptor: así es como "el canal pasa por el espía".

### Paso 1 — Sin cifrado y sin permutación (`plain`)

**PC A (emisor):**

```powershell
.\aes-steganography.exe send -i portada.png --to IP_ESPIA:9000 --mode plain -m "Nos vemos a las 8 en la biblioteca central."
```

**Lo que se ve en el espía:**

```
================ imagen #1 interceptada ================
[espía] lectura directa de los LSB en orden: «Nos vemos a las 8 en la biblioteca central.»
[espía] chi-cuadrado (primer 10 %):       p = 0.000  detectado: no
[espía] RS (fracción con bits reemplazados): 0.000  detectado: no
[espía] VEREDICTO: MENSAJE LEÍDO: sin cifrado no hay secreto
```

**Qué explicar:** el espía no necesita ninguna clave. Lee el último bit de los primeros valores de color *en orden*: los primeros 32 bits le dan la longitud y los siguientes, el texto. Esconder no es cifrar: si alguien sabe (o adivina) dónde mirar, el mensaje queda expuesto. Fíjate en que chi-cuadrado y RS **no** lo detectan (el mensaje es corto y el texto no parece aleatorio), pero da igual: se leyó directamente.

El receptor también lo lee, claro:
```
[receptor] mensaje: Nos vemos a las 8 en la biblioteca central.
```

### Paso 2 — Cifrado pero sin permutación (`sequential`)

**PC A:**

```powershell
$env:STEGO_PASSWORD = 'Kq7#vz!e-2026'
.\aes-steganography.exe send -i portada.png --to IP_ESPIA:9000 --mode sequential -f mensaje_largo.txt
```

**En el espía:**

```
[espía] lectura directa de los LSB en orden: nada legible
[espía] chi-cuadrado (primer 10 %):       p = 0.992  detectado: SÍ
[espía] RS (fracción con bits reemplazados): 0.762  detectado: SÍ
[espía] diccionario: 12 contraseñas probadas, ninguna sirve
[espía] VEREDICTO: hay datos ocultos, pero cifrados: no se pueden leer
```

**Qué explicar:**
- AES-256-GCM protege la **confidencialidad**: lo que hay en los LSB parece ruido y sin la contraseña no se puede descifrar.
- Pero los bits se escribieron **en orden y por reemplazo**, y eso deja huella estadística:
  - **Chi-cuadrado (Westfeld-Pfitzmann):** el reemplazo LSB con bits aleatorios iguala las frecuencias de cada par de valores (2k, 2k+1). En el primer 10 % de la imagen eso es casi seguro (p ≈ 1).
  - **RS (Fridrich):** estima qué fracción de la imagen lleva bits reemplazados (aquí ~76 %, en la parte ocupada).
- Abre `interceptadas\interceptada_2_lsb.png`: el plano de LSB muestra un **bloque de ruido arriba** (donde se escribió en orden) y estructura natural abajo.
- Conclusión: el espía **sabe que hay un mensaje secreto**, aunque no lo pueda leer. En esteganografía eso ya es un fallo: el objetivo es que ni siquiera se sepa que hay comunicación.

Se usa `mensaje_largo.txt` (~96 KB) porque la detección estadística necesita que el mensaje ocupe una parte apreciable de la imagen.

### Paso 3 — Nuestro esquema completo (`ours`, formato v1)

**PC A** (con la misma contraseña fuerte):

```powershell
.\aes-steganography.exe send -i portada.png --to IP_ESPIA:9000 --mode ours -f mensaje_largo.txt
```

**En el espía:**

```
[espía] lectura directa de los LSB en orden: nada legible
[espía] chi-cuadrado (primer 10 %):       p = 0.000  detectado: no
[espía] RS (fracción con bits reemplazados): 0.004  detectado: no
[espía] diccionario: 12 contraseñas probadas, ninguna sirve
[espía] VEREDICTO: no se detecta nada: la imagen parece limpia
```

**En el receptor**, con la contraseña correcta, el mensaje sale completo.

**Qué explicar** — las tres capas, una por cada problema de los pasos anteriores:
1. **Qué** se escribe: AES-256-GCM. Sin la contraseña no se lee (problema del paso 1).
2. **Dónde** se escribe: la permutación Fisher-Yates alimentada por AES-256-CTR con una clave derivada de la contraseña reparte los bits por **toda** la imagen. El espía no sabe qué posiciones mirar, y no hay un "bloque" en el primer 10 % (abre `interceptada_3_lsb.png`: no se ve ningún bloque).
3. **Cómo** se escribe: LSB matching (±1 al azar) en vez de reemplazo, así no se igualan los pares (2k, 2k+1) y chi-cuadrado y RS no reaccionan (problema del paso 2).

Además el salt va escondido en posiciones que dependen solo de la contraseña y la cabecera va enmascarada (XOR con `k_hdr`): **no hay ningún byte en posición fija ni con estructura reconocible**.

### Paso 4 (opcional) — Contraseña débil: ataque de diccionario

El mejor cifrado no sirve con una contraseña mala. **PC A:**

```powershell
$env:STEGO_PASSWORD = '123456'
.\aes-steganography.exe send -i portada.png --to IP_ESPIA:9000 --mode ours -m "Nos vemos a las 8 en la biblioteca central."
```

**En el espía:**

```
[espía] diccionario: contraseña «123456» encontrada (ours): «Nos vemos a las 8 en la biblioteca central.»
[espía] VEREDICTO: MENSAJE LEÍDO: la contraseña era débil
```

(El receptor, que espera `Kq7#vz!e-2026`, dirá que no puede leerlo: es lo esperado.)

**Qué explicar:** el espía prueba cada contraseña del diccionario con el mismo algoritmo público (principio de Kerckhoffs: la seguridad está en la clave, no en ocultar el método). Argon2id hace que **cada intento cueste** tiempo y memoria (19 MiB, 2 pasadas), lo que frena ataques masivos, pero no salva una contraseña que está en la primera línea del diccionario.

### Paso 5 (opcional) — Espía activo: altera la imagen

Detén el espía (`Ctrl+C`) y arráncalo en modo activo, invirtiendo el 1 % de los LSB antes de reenviar:

```powershell
.\aes-steganography.exe relay --forward IP_RECEPTOR:9000 --tamper 0.01
```

**PC A**, primero en `plain` y luego en `ours` (contraseña fuerte):

```powershell
.\aes-steganography.exe send -i portada.png --to IP_ESPIA:9000 --mode plain -m "Transfiere 100 pesos a la cuenta 1234"
$env:STEGO_PASSWORD = 'Kq7#vz!e-2026'
.\aes-steganography.exe send -i portada.png --to IP_ESPIA:9000 --mode ours -m "Transfiere 100 pesos a la cuenta 1234"
```

**En el receptor:**

```
[receptor] #… modo plain ...
[receptor] mensaje: Transfiere 100 Pesos$A la`cue�ta 1234
[receptor] #… modo ours ...
[receptor] NO se pudo leer: contraseña incorrecta o imagen alterada
```

**Qué explicar:** sin autenticación, el receptor acepta un mensaje **modificado sin enterarse**. GCM añade un *tag* de 16 bytes que autentica el cifrado: cualquier bit alterado hace fallar la verificación y el receptor **rechaza** el mensaje en lugar de creerse uno falso (integridad). El error es deliberadamente el mismo que con contraseña incorrecta, para no darle pistas al atacante.

---

## 4. Variantes útiles

- **Sin red** (por si el hotspot falla en clase): todo puede correrse en un solo PC usando `127.0.0.1`. Tres terminales:
  ```powershell
  # Terminal 1 (receptor)
  .\aes-steganography.exe receive --listen 127.0.0.1:9001
  # Terminal 2 (espía)
  .\aes-steganography.exe relay --listen 127.0.0.1:9000 --forward 127.0.0.1:9001 --wordlist diccionario.txt
  # Terminal 3 (emisor)
  .\aes-steganography.exe send -i portada.png --to 127.0.0.1:9000 --mode plain -m "hola"
  ```
- **Analizar un PNG suelto** (sin red), por ejemplo una imagen guardada con `--save`:
  ```powershell
  .\aes-steganography.exe send -i portada.png --to IP_ESPIA:9000 --mode ours -m "hola" --save enviada.png
  .\aes-steganography.exe spy enviada.png --wordlist diccionario.txt --lsb plano.png
  ```
- **Ver qué píxeles cambió el emisor** (comparando con la portada original):
  ```powershell
  .\aes-steganography.exe diff -o portada.png -s interceptadas\interceptada_2.png -O cambios.png
  ```
  En `sequential` los cambios se concentran arriba; en `ours` se reparten por toda la imagen.
- **Otro puerto:** `receive --listen 0.0.0.0:9100`, `relay --listen 0.0.0.0:9200 --forward IP_RECEPTOR:9100`, y el emisor envía a `IP_ESPIA:9200`.

---

## 5. Cómo funciona por dentro

Código: `src/demo.rs` (lógica, probada con tests) y los subcomandos en `src/main.rs`.

**Formatos de cada modo:**

```
plain:       longitud (u32) | mensaje                                 en orden, reemplazo
sequential:  salt (16) | nonce (12) | longitud (u32) | cifrado | tag (16)   en orden, reemplazo
ours (v1):   etapa 1: salt (16)                       posiciones = f(contraseña)
             etapa 2: cabecera^k_hdr | nonce | cifrado | tag   posiciones = f(k_perm)    LSB matching
```

En `sequential` la longitud va como dato autenticado (AAD) de GCM. `ours` es exactamente el formato v1 de la librería (`stego::hide` / `stego::reveal`), el mismo que usan `hide`/`reveal` y la web.

**Trama TCP** (la "red" de la demo):

```
"STEG" (4 bytes) | modo (1 byte) | longitud del PNG (u64) | PNG
```

El modo viaja en la trama solo para que el receptor sepa cómo revelar. **El análisis del espía no lo usa**: trabaja únicamente con los píxeles, como lo haría un atacante real (el `relay` lo imprime aparte para que se vea que no influye).

**Qué hace el espía (`spy`)**, sin contraseña:
1. *Lectura directa*: interpreta los primeros 32 LSB en orden como longitud y lee ese número de bytes; si salen como texto UTF-8 legible, lo muestra.
2. *Chi-cuadrado* sobre el primer 10 % de los valores de color (umbral p > 0.5).
3. *RS* sobre toda la imagen (umbral > 5 %).
4. *Diccionario* (`--wordlist`): cada contraseña se prueba con `sequential` y con `ours`. Cada intento cuesta una o dos derivaciones Argon2id.
5. Guarda el plano LSB del canal verde (`interceptada_N_lsb.png`): blanco = LSB 1, negro = LSB 0.

**Ataque activo (`--tamper`)**: invierte el LSB de cada valor de color con la probabilidad indicada y reenvía la imagen modificada.

---

## 6. Problemas frecuentes

| Síntoma | Causa probable | Solución |
|---|---|---|
| `send` → *No se puede establecer una conexión… denegó* | El espía no está escuchando, IP equivocada, o firewall | Revisa que `relay` esté corriendo, la IP con `ipconfig`, y el paso 2.3 |
| `relay` → error al reenviar | El receptor no está escuchando o firewall en B | Arranca `receive` en B y revisa su firewall |
| `ping` falla entre PCs | Aislamiento de clientes del hotspot | Ver nota del paso 2.2, o usa la variante sin red |
| *Only one usage of each socket address…* | Ya hay algo en el puerto 9000 | Cierra la otra instancia o usa otro puerto |
| `message needs N bits but the image only holds M` | Mensaje demasiado grande para la portada | Usa un mensaje más corto o una portada más grande |
| El receptor dice *contraseña incorrecta* | Emisor y receptor no usan la misma contraseña (o el espía está en `--tamper`) | Revisa `$env:STEGO_PASSWORD` en ambos |

## 7. Guion corto para la exposición (≈ 5 min)

1. **Contexto (30 s):** "Tres equipos: emisor, receptor y un nodo comprometido en medio que se queda con una copia de todo lo que pasa."
2. **`plain` (1 min):** el espía lee el mensaje al instante → esconder ≠ cifrar.
3. **`sequential` (1 min):** no lo lee, pero chi-cuadrado y RS gritan "aquí hay algo" y el plano LSB muestra el bloque → cifrar ≠ ser indetectable.
4. **`ours` (1 min):** nada legible y nada detectado; el receptor lo lee perfecto → cifrado + permutación + LSB matching.
5. **Contraseña débil (45 s):** el diccionario la rompe → la seguridad depende de la clave (Kerckhoffs), Argon2id solo encarece cada intento.
6. **Espía activo (45 s):** `plain` llega alterado sin aviso; `ours` lo rechaza → GCM da integridad, no solo confidencialidad.
