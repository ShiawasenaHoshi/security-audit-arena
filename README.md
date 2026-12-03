# security-audit-arena

Воспроизводимый стенд для сравнения методик AI-аудита безопасности кода (скиллы, плагины, инструменты) между собой и с контролем «та же модель, без методики» — на разных агентах (Claude Code, Cursor, Gemini CLI, opencode).

Статус: минимальная обвязка, раннер `claude`, этап 1 скоринга. См. [DESIGN.md](DESIGN.md) и пул целей [targets.yaml](targets.yaml).

## Запуск

```bash
uv sync
# авторизация claude: токен из `claude setup-token`
#   в переменной CLAUDE_CODE_OAUTH_TOKEN или в файле ~/.config/security-audit-arena/claude-oauth-token (chmod 600)
uv run arena run --targets smoke --runners claude --arms control,cloudflare,mantis-lite --repeats 1
uv run arena score  --run <run-id>
uv run arena report --run <run-id>
```

- `--targets`: id, список через запятую или пресет из `targets.yaml` (`smoke`, `small`, `all`).
- `--fresh-after YYYY-MM-DD`: порог свежести; по умолчанию cutoff раннера (`runners/<name>.yaml`).
- `--parallel N`, `--model`, `--max-budget-usd`, `--timeout-s` — переопределения для отладки.
- Холостой прогон обвязки: `--arms probe --model claude-haiku-5-5 --max-budget-usd 0.5`.

## Как устроено

- `arena/fetch.py` — снимок цели по `vuln_commit` (tar.gz с GitHub, без `.git`, `CHANGELOG*`, `SECURITY.md`, без ссылок) в `snapshots/`; скиллы по зафиксированному коммиту в `vendor/`; диапазоны строк фикса для скоринга.
- `arena/runner_claude.py` — `claude -p --output-format stream-json --verbose`, пустые `CLAUDE_CONFIG_DIR` и `HOME` на прогон, скиллы ставятся в `CLAUDE_CONFIG_DIR/skills`, загрузка проверяется по `system/init`. Права: чтение только снимка, папки вывода и скиллов; запись только в папку вывода; без Bash/WebFetch/WebSearch/MCP. Расход — из `modelUsage` и `total_cost_usd` (включают сабагентов).
- `arms/*.yaml` — промпт, скиллы, нормализатор. `arena/normalize.py` переводит отчёты Cloudflare (`report-schema.json`) и Mantis (`workspace/findings/*.json`) в общую схему детерминированно.
- `arena/score.py` — этап 1: тот же файл и пересечение строк с диффом фикса ±15 или та же функция.

Результаты: `runs/<run-id>/<target>/<runner>/<arm>/r<k>/` — `transcript.jsonl`, `findings.json`, `usage.json`, `manifest.json`, `score_stage1.json`, `raw/`; сводка `runs/<run-id>/stage1.md`. `runs/` не коммитится до проверки.

## Ограничения текущей версии

- Изоляция только на хосте: без контейнера и сетевого фильтра (DESIGN.md §7). Записывается в `manifest.json` → `isolation`.
- Без Bash методики не могут запускать свои скрипты-валидаторы; промпты плеч это оговаривают.
- Этап 1 без LLM-матчера и без проверки семейства CWE.
