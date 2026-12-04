# security-audit-arena

Воспроизводимый стенд для сравнения методик AI-аудита безопасности кода (скиллы, плагины, инструменты) между собой и с контролем «та же модель, без методики» — на разных агентах (Claude Code, Cursor, Gemini CLI, opencode).

Статус: минимальная обвязка, раннер `claude`, этап 1 скоринга. См. [DESIGN.md](DESIGN.md) и пул целей [targets.yaml](targets.yaml).

## Запуск

```bash
uv sync
# авторизация claude: токен из `claude setup-token`
#   в переменной CLAUDE_CODE_OAUTH_TOKEN или в файле ~/.config/security-audit-arena/claude-oauth-token (chmod 600)
uv run arena run --targets smoke --runners claude --arms control,cloudflare-quick,mantis-lite --repeats 1
uv run arena score  --run <run-id>
uv run arena report --run <run-id>
```

- `--targets`: id, список через запятую или пресет из `targets.yaml` (`smoke`, `small`, `all`).
- `--fresh-after YYYY-MM-DD`: порог свежести; по умолчанию cutoff раннера (`runners/<name>.yaml`).
- `--parallel N`, `--model`, `--max-budget-usd`, `--timeout-s` — переопределения для отладки.
- `--isolation docker|host`: по умолчанию `docker` (см. ниже); `host` — без shell, только чтение.
- Холостой прогон обвязки: `--arms probe-docker --model claude-haiku-5-5 --max-budget-usd 0.5` (или `--arms probe --isolation host`).

Нужен Docker. Образы `arena-base`, `arena-php` собираются из `docker/` при первом запуске, egress-прокси — `mitmproxy/mitmproxy:12.3.1`.

## Как устроено

- `arena/fetch.py` — снимок цели по `vuln_commit` (tar.gz с GitHub, без `.git`, `CHANGELOG*`, `SECURITY.md`, без ссылок) в `snapshots/`; скиллы по зафиксированному коммиту в `vendor/`; диапазоны строк фикса для скоринга.
- `arena/runner_claude.py` — `claude -p --output-format stream-json --verbose`, пустые `CLAUDE_CONFIG_DIR` и `HOME` на прогон, `--setting-sources user`, скиллы ставятся в `CLAUDE_CONFIG_DIR/skills`, загрузка проверяется по `system/init`. Расход — из `modelUsage` и `total_cost_usd` (включают сабагентов), запасной учёт — по событиям `assistant`.
- `arena/docker_env.py` — docker-изоляция: контейнер на прогон (read-only rootfs, `--cap-drop ALL`, стандартный seccomp, не root), своя `--internal` сеть, egress-прокси (`docker/inject_auth.py`), который пускает только `api.anthropic.com` и подставляет настоящий токен вместо фиктивного. В контейнере есть Bash и тулинг языка цели; код цели исполнять можно. Зависимости цели ставятся заранее без скриптов.
- Режим host: без Bash/WebFetch/WebSearch/MCP; чтение только снимка, папки вывода и скиллов; запись только в папку вывода.
- `arms/*.yaml` — промпт, скиллы, нормализатор. `arena/normalize.py` переводит отчёты Cloudflare (`report-schema.json`) и Mantis (`workspace/findings/*.json`) в общую схему детерминированно.
- `arena/score.py` — этап 1: тот же файл и пересечение строк с диффом фикса ±15 или та же функция.

Результаты: `runs/<run-id>/<target>/<runner>/<arm>/r<k>/` — `transcript.jsonl`, `findings.json`, `usage.json`, `manifest.json`, `score_stage1.json`, `raw/`; сводка `runs/<run-id>/stage1.md`. `runs/` не коммитится до проверки.

## Ограничения текущей версии

- Тулинг есть только для PHP (`arena-php`); для Go, Rust, Python-целей нужны свои образы и подготовка зависимостей.
- Код цели в контейнере может тратить квоту подписки через прокси (фиктивный токен годится для API) — но не может вынести токен или данные к чужому ключу.
- Нет квоты на диск для `/work/out` и `/work/scratch`.
- Этап 1 без LLM-матчера и без проверки семейства CWE; совпадение по строкам ±15 всё ещё даёт ложные срабатывания в соседнем коде.
