# commit-cleaner-tool

> **¿Cansado de becarios que filtran API keys?**
> ¿Harto del clásico `git add . && git commit -m "avances viernes"` seguido de *"tranqui, ya lo borré en el siguiente commit"*?
> ¿Alguien subió la contraseña de producción, el certificado `.pem` y su fe en la humanidad a un repo público?

Bienvenido a **`commit_cleaner.py`**: una herramienta **quirúrgica y (cuando hace falta) nuclear** escrita en Python 3 puro + Git CLI para arrancar fugas de datos, secretos, archivos prohibidos y commits vergonzosos de tu historial sin dejar ni el polvo en el reflog.

**Cero dependencias externas.** Ni `pip install`, ni BFG en Java, ni rezarle a Stack Overflow a las 3 de la mañana.

![commit-cleaner-tool terminal demo](assets/demo.svg)

---

## ADVERTENCIA NUCLEAR (lee esto antes de pulsar Enter)

Esto **NO** es un *"deshacer"* bonito ni una papelera de reciclaje.

`commit_cleaner.py` **BORRA DE VERDAD** cualquier cosa o rastro que le pidas eliminar:

- Commits concretos, rangos de commits, los últimos `N` o **todo el historial entero**.
- Archivos sensibles (`.env`, `*.pem`, `id_rsa`, `credentials.json`, etc.) en todos los commits del alcance.
- API keys, tokens, contraseñas y patrones regex dentro de archivos **y dentro de los mensajes de commit**.
- Ramas y tags antiguos que retengan commits descartados (si lo pides o en modo `nuke`).
- `refs/original/*`, `refs/notes/*`, **stashes** (salvo `--keep-stash`), archivos residuales de `.git/` (`ORIG_HEAD`, `COMMIT_EDITMSG`, `FETCH_HEAD`, `MERGE_MSG`, `MERGE_HEAD`), **reflogs** y cualquier objeto inalcanzable/dangling tras ejecutar `git repack -Ad`, `git prune-packed`, `git prune --expire=now` y `git gc --prune=now --aggressive`.

Para ejecutar cualquier operación destructiva (salvo que pases `--yes`), el script te pedirá escribir literalmente **`BORRAR`**. Si te tiembla el dedo, usa `--dry-run` primero.

---

## Requisitos

- **Python 3.10+** (probado en Python 3.14, solo biblioteca estándar).
- **Git** instalado en el `PATH` (probado en Git 2.98).

Hazlo ejecutable si quieres:

```bash
chmod +x commit_cleaner.py
```

---

## Inicio rápido (y modo para cuando ya estás sudando frío)

Si lo ejecutas sin argumentos, lanza el **asistente interactivo en español**:

```bash
python3 commit_cleaner.py
```

O ve directo al grano:

```bash
# 1. Mira dónde está la bomba antes de tocar nada (solo lectura)
python3 commit_cleaner.py scan --repo /ruta/a/tu/repo --include-unreachable

# 2. Simula la limpieza sin romper nada todavía
python3 commit_cleaner.py redact --repo /ruta/a/tu/repo --auto-secrets --all --dry-run

# 3. Haz un backup EXTERNO (si lo metes dentro del repo, el script te regaña y aborta)
python3 commit_cleaner.py redact --repo /ruta/a/tu/repo --auto-secrets --all \
  --backup-bundle /tmp/backup-antes-del-desastre.bundle
```

*(Sí: cuando termines de verificar que todo está limpio, destruye ese bundle con `shred -u /tmp/backup-antes-del-desastre.bundle` o habrás guardado tus propios secretos en una cajita muy mona).*

---

## Todos los modos de uso

### 1. `scan` — Encuentra las bombas antes que los bots rusos

Modo **solo lectura**. Escanea:
- Mensajes de todos los commits.
- Todos los blobs únicos del historial (y todas las rutas reales, incluidas copias idénticas).
- Opcionalmente blobs inalcanzables/dangling (`--include-unreachable`).
- Tu carpeta de trabajo actual (salvo `--no-working-tree`).

Enmascara los secretos por defecto (`AKIA...MPLE`) para que no los vuelvas a filtrar compartiendo una captura de pantalla por Slack.

```bash
# Escaneo completo con salida legible
python3 commit_cleaner.py scan --repo .

# Incluir objetos huérfanos/dangling y buscar una cadena exacta
python3 commit_cleaner.py scan --repo . --include-unreachable --string "mi-secreto-ultracritico"

# Salida JSON para CI o para mandársela al CTO sin llorar
python3 commit_cleaner.py scan --repo . --json
```

**Códigos de salida:** `0` = limpio | `2` = hay fugas detectadas.

---

### 2. `purge-files` — *"Tranquilo, ya borré el `.env` en el commit de después"*

Spoiler: en Git **nada** se borra por eliminarlo en otro commit. `purge-files` arranca los archivos de todos los commits del alcance elegido y ejecuta la limpieza forense completa.

```bash
# Purgar archivos concretos y globs de TODO el historial y añadirlos a .gitignore
python3 commit_cleaner.py purge-files --repo . \
  --path .env --path "*.pem" --path "secrets/" \
  --all --add-gitignore

# Purgar la lista integrada de archivos sensibles (.env, *.pem, *.key, id_rsa, credentials.json...)
python3 commit_cleaner.py purge-files --repo . --sensitive-defaults --all

# Purgar SOLO en los últimos 3 commits (si lo pillaste antes de que escale)
python3 commit_cleaner.py purge-files --repo . --path config/prod.env --depth 3

# Purgar solo a partir de un commit concreto
python3 commit_cleaner.py purge-files --repo . --path "*.key" --since-commit a1b2c3d
```

---

### 3. `redact` — Borrar API keys sin demoler todo el archivo

Sustituye cadenas literales, archivos de secretos, regex personalizadas y/o patrones conocidos (AWS, GitHub, OpenAI/Stripe, Google API Keys, Slack, claves privadas PEM, URLs de BD con credenciales y asignaciones genéricas de contraseñas) tanto en archivos como en **mensajes de commit**.

Por defecto **omite archivos binarios** (con bytes NUL) para no convertir tu logo PNG en arte moderno.

```bash
# Autodetección de secretos conocidos en todo el historial
python3 commit_cleaner.py redact --repo . --auto-secrets --all

# Cadenas literales y reemplazo personalizado
python3 commit_cleaner.py redact --repo . \
  --string "super_secret_token_123" \
  --replacement "[CLAVE_DEL_BECARIO_CENSURADA]" \
  --all

# Cargar lista de secretos desde un archivo (1 por línea o secreto==>REEMPLAZO)
python3 commit_cleaner.py redact --repo . --secrets-file /tmp/secretos.txt --all

# Solo en los últimos 5 commits
python3 commit_cleaner.py redact --repo . --auto-secrets --depth 5

# Expresión regular custom (sin tocar mensajes de commit)
python3 commit_cleaner.py redact --repo . --pattern "MIAPP-[A-Z0-9]{16}" --no-clean-messages --all
```

---

### 4. `truncate` — Cuando quieres controlar *exactamente* hasta qué nivel borrar

Cinco formas distintas de amputar commits según cómo de grave haya sido el viernes:

| Opción | Qué hace exactamente |
| --- | --- |
| `--keep-last N` | Conserva solo los **últimos N** commits y convierte el N-ésimo en la nueva raíz (corta todo lo anterior). |
| `--truncate-before SHA` | Elimina **todo lo anterior** al commit `SHA` (ese commit pasa a ser raíz). |
| `--drop-last N` | Descarta los **últimos N** commits (cuando el desastre ocurrió al final). |
| `--drop-after SHA` | Retrocede la rama al commit `SHA` y destruye todo lo posterior. |
| `--squash-last N` | Aplasta los **últimos N** commits en **1 solo commit** con el estado actual limpio (borrando los errores intermedios). |

```bash
# Conservar solo los últimos 3 commits y borrar ramas/tags viejos que retengan los antiguos
python3 commit_cleaner.py truncate --repo . --keep-last 3 --prune-other-refs

# Descartar los últimos 2 commits
python3 commit_cleaner.py truncate --repo . --drop-last 2

# Cortar todo lo que ocurrió antes de un commit concreto
python3 commit_cleaner.py truncate --repo . --truncate-before deadbeef --prune-other-refs

# Retroceder hasta un commit bueno y fulminar lo posterior
python3 commit_cleaner.py truncate --repo . --drop-after cafebabe

# Aplastar los últimos 4 commits en 1 solo commit limpio (erradicando el secreto del commit intermedio)
python3 commit_cleaner.py truncate --repo . --squash-last 4 --message "Release limpia"
```

---

### 5. `nuke` — La opción nuclear (borrón y cuenta nueva de verdad)

Cuando el historial es un campo de minas y prefieres empezar de cero con **1 único commit limpio**.

Incluye un **bloqueo de seguridad automático**: antes de borrar el historial, escanea tu árbol de trabajo. Si el `.env` sigue ahí tirado, **se niega a continuar** para que no hagas el ridículo de nuclear el repo y volver a commitear la misma API key.

```bash
# Borra TODO el historial, todas las demás ramas, todos los tags, stashes y reflogs;
# además elimina .env antes de crear el nuevo commit raíz único.
python3 commit_cleaner.py nuke --repo . \
  --remove-path .env --remove-path "certs/*.pem" \
  --message "Initial commit (esta vez sin credenciales, lo juro)"

# Lo mismo, pero además haciendo force-push y limpiando ramas/tags remotos sobrantes
python3 commit_cleaner.py nuke --repo . --remove-path .env --push-force --prune-remote
```

*(Si de verdad quieres saltar el bloqueo de secretos del working tree —mala idea, pero eres adulto—, existe `--allow-secrets-in-tree`).*

---

### 6. `rewrite-authors` — Cuando alguien commiteó con `el_destructor69@hotmail.com`

```bash
# Reemplazar un email específico en todo el historial
python3 commit_cleaner.py rewrite-authors --repo . \
  --old-email "becario@personal.com" \
  --new-name "Equipo de Ingeniería" \
  --new-email "dev@empresa.com" \
  --all

# Anonimizar absolutamente todos los commits
python3 commit_cleaner.py rewrite-authors --repo . \
  --anonymize-all \
  --new-name "Maintainer" \
  --new-email "noreply@empresa.com" \
  --all
```

---

### 7. `deep-clean` — Limpieza forense profunda

Si ya reescribiste commits a mano y solo quieres asegurarte de que no queden cadáveres en el armario de `.git/`:

```bash
python3 commit_cleaner.py deep-clean --repo . --drop-notes
```

Elimina `refs/original/*`, `refs/notes/*` (opcional), stashes (salvo `--keep-stash`), archivos residuales de `.git/`, caduca todos los reflogs con `--expire=now --expire-unreachable=now --all`, ejecuta `repack -Ad`, `prune-packed`, `prune --expire=now`, `gc --prune=now --aggressive` y verifica que no queden commits ni blobs inalcanzables/dangling.

---

## Resumen de flags comunes

| Flag | Descripción |
| --- | --- |
| `--repo RUTA` | Ruta del repositorio Git objetivo (por defecto: `.`). |
| `--dry-run` | Simula la operación y muestra qué se borraría sin tocar nada. |
| `--backup-bundle RUTA` | Crea un `git bundle` completo **fuera** del repositorio antes de borrar. |
| `--yes` | Omite la confirmación manual (`BORRAR`). Úsalo con cabeza (o en CI). |
| `--all` / `--depth N` / `--since-commit SHA` | Controla hasta qué nivel de commits se aplica la limpieza. |
| `--branch RAMA` | Rama objetivo (por defecto: rama actual). |
| `--keep-stash` | Evita borrar los stashes durante `deep-clean`. |
| `--push-force` | Ejecuta `git push --force` automáticamente **solo si la verificación forense pasa**. |
| `--remote NOMBRE` | Remoto destino (por defecto: `origin`). |

---

## La incómoda verdad sobre GitHub

Limpiar el repositorio local y hacer `push --force` es **necesario**, pero **no mágico**:

1. **Rota TODAS las claves inmediatamente.** Si una API key estuvo en un repo público más de 30 segundos, asume que ya la tiene alguien minando cripto en tu cuenta de AWS.
2. **En GitHub pueden quedar rastros temporales o permanentes:**
   - Caché de commits antiguos accesible si alguien conoce el SHA exacto.
   - Referencias internas de Pull Requests (`refs/pull/*`).
   - Forks, issues, comentarios y logs de GitHub Actions.
   - Si fue crítico, abre ticket en **GitHub Support** para pedir purga de vistas/cachés.
3. **Avisa a tu equipo** para que nadie vuelva a hacer `git push` desde una copia sucia:
   ```bash
   git fetch origin && git reset --hard origin/main
   ```
   *(O, siendo realistas: que borren la carpeta y vuelvan a clonar).*

---

## Verificación forense integrada

Después de cada operación destructiva (excepto `--dry-run`), el script comprueba automáticamente:
- Que `refs/original/` está vacío.
- Que `git fsck --full --unreachable --dangling` reporta **0 commits y 0 blobs** huérfanos/dangling.
- Que no quedan rastros de los archivos purgados, cadenas/regex redactadas, commits descartados o autores antiguos dentro del alcance.
- Si algo falla, **bloquea automáticamente `--push-force`**.

---


## Licencia

Este proyecto se distribuye bajo la **PolyForm Noncommercial License 1.0.0** ([LICENSE](./LICENSE)).

Puedes usarlo, modificarlo y compartirlo libremente para **fines personales, educativos, de investigación u organizaciones sin ánimo de lucro**. Si quieres usarlo para salvarle el culo a una empresa o hacer negocio con él, **el uso comercial está prohibido** (sí, toca escribirlo antes de que alguien lo empaquete como SaaS por 49 €/mes).

```text
Required Notice: Copyright 2026 4n0m4l14 (https://github.com/4n0m4l14/commit-cleaner-tool)
```

> **¿Necesitas una licencia comercial o una auditoría/limpieza asistida de un repositorio de empresa?**  
> Escríbeme por [LinkedIn](https://www.linkedin.com/in/christian-pizarro-ciberseguridad/) (o vía mi [asistente automatizado](https://t.me/christian_pizarro_goblin_bot)).

