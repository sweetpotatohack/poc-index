#!/usr/bin/env python3
"""Render README.md from data/pocs.json (Russian index of PoC repositories)."""
import json
import os
from datetime import date

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
DATA = os.path.join(ROOT, "data", "pocs.json")
README = os.path.join(ROOT, "README.md")


def cell(v):
    if v is None:
        return ""
    return str(v).replace("|", "\\|").replace("\n", " ").strip()


def table(headers, rows):
    out = ["| " + " | ".join(headers) + " |",
           "|" + "|".join(["---"] * len(headers)) + "|"]
    for r in rows:
        out.append("| " + " | ".join(cell(x) for x in r) + " |")
    return "\n".join(out)


def repo_link(e):
    name = e.get("repo") or e.get("name")
    url = e.get("url")
    if not url:
        return f"`{name}` (private)"
    return f"[{name}]({url})"


def main():
    d = json.load(open(DATA, encoding="utf-8"))
    meta = d.get("meta", {})
    entries = d.get("entries", [])
    verified = sorted([e for e in entries if e.get("category") == "verified"],
                      key=lambda e: e.get("cve", ""))
    twoshell = sorted([e for e in entries if e.get("category") == "2shell"],
                      key=lambda e: (e.get("family_name", ""), e.get("cve", "")))
    catalogs = [e for e in entries if e.get("category") == "catalog"]
    tools = [e for e in entries if e.get("category") == "tool"]

    s_verified = len(verified)
    s_2s = len(twoshell)
    s_2s_tested = sum(1 for e in twoshell if e.get("tested"))
    s_2s_poc = sum(1 for e in twoshell if "PoC в репо" in (e.get("status") or ""))
    s_2s_docs = s_2s - s_2s_tested - s_2s_poc
    total_cve_repos = s_verified + s_2s + sum(1 for e in tools if (e.get("cve") or "").startswith("CVE-"))

    lines = []
    lines.append("# Индекс PoC и security-research репозиториев")
    lines.append("")
    lines.append("> Только для авторизованного тестирования. Все материалы предназначены для проверки собственных систем и лабораторий или работ по письменному разрешению.")
    lines.append("")
    lines.append("Сводная таблица публичных PoC-репозиториев [@sweetpotatohack](https://github.com/sweetpotatohack): что эксплуатирует, какие версии уязвимы, какой импакт и что нужно для эксплуатации.")
    lines.append("")
    lines.append("## Сводка")
    lines.append("")
    lines.append(f"- **Индивидуальные проверенные CVE-репозитории:** {s_verified}")
    lines.append(f"- **2Shell 2026 per-CVE репозитории:** {s_2s} (✅ проверено в Docker-лабе: {s_2s_tested}; 🧪 PoC в репо без Docker-проверки: {s_2s_poc}; 📄 разбор + ссылки на публичные PoC: {s_2s_docs})")
    lines.append(f"- **Каталоги/агрегаторы:** {len(catalogs)}")
    lines.append(f"- **Дополнительные PoC/инструменты:** {len(tools)}")
    lines.append(f"- **Всего индивидуальных CVE-репозиториев в таблицах:** {total_cve_repos}")
    lines.append(f"- **Срез:** {meta.get('generated', date.today().isoformat())}")
    lines.append("")
    lines.append("## Как читать статусы")
    lines.append("")
    lines.append("| Статус | Значение |")
    lines.append("|---|---|")
    lines.append("| ✅ | Есть PoC/лаба в репозитории; эксплуатация подтверждена в Docker-лабе (собственная или vendored). |")
    lines.append("| 🧪 | PoC-код в репозитории есть, но в Docker-лабе не проверялся (Windows-only / проприетарный таргет). |")
    lines.append("| 📄 | В репозитории разбор и ссылки на публичные PoC; собственного исполняемого PoC/лабы нет. |")
    lines.append("| 📚 | Каталог / сканер / исследование (не отдельный CVE PoC). |")
    lines.append("| 🔒 | Private-репозиторий (публичной ссылки нет). |")
    lines.append("")
    lines.append("> **Импакт** указан по CVSS/описанию вендора и по результату проверки в лабе. **Что нужно** — минимальные условия для эксплуатации: сетевой доступ, учётка/права, конфигурация цели, взаимодействие жертвы и т.п. Для реальных целей используйте только разрешённый scope.")
    lines.append("")
    lines.append("## 1. Проверенные PoC (Docker-лабы)")
    lines.append("")
    lines.append("Репозитории с собственными PoC и воспроизводимыми Docker-лабами; эксплуатация подтверждена в этом окружении.")
    lines.append("")
    rows = []
    for e in verified:
        rows.append([
            f"`{e.get('cve')}`",
            repo_link(e),
            e.get("what"),
            e.get("affected"),
            e.get("impact"),
            e.get("requirements"),
            e.get("status"),
        ])
    lines.append(table(
        ["CVE", "Репозиторий", "Что эксплуатирует", "Уязвимые версии / условия",
         "Импакт", "Что нужно для эксплуатации", "Статус"], rows))
    lines.append("")
    lines.append("## 2. 2Shell 2026 — per-CVE репозитории")
    lines.append("")
    lines.append("49 per-CVE репозиториев по семействам 2026 *2Shell (WordPress, PHP, Rails, nginx, Plex, N-able, CODESYS, vBulletin, IIS и др.). Для 5 CVE в репозитории включён upstream PoC и Docker-лаба (WP2Shell, PHP2Shell, KindaRails2Shell); для остальных — разбор, версии, фиксы и ссылки на публичные PoC.")
    lines.append("")
    rows = []
    for e in twoshell:
        rows.append([
            f"`{e.get('cve')}`",
            e.get("family_name"),
            repo_link(e),
            e.get("what"),
            e.get("affected"),
            e.get("impact"),
            e.get("requirements"),
            e.get("status"),
        ])
    lines.append(table(
        ["CVE", "Семейство", "Репозиторий", "Что эксплуатирует", "Уязвимые версии",
         "Импакт", "Что нужно для эксплуатации", "Статус"], rows))
    lines.append("")
    lines.append("## 3. Каталоги, сканеры и агрегаторы")
    lines.append("")
    rows = []
    for e in catalogs:
        rows.append([
            repo_link(e),
            e.get("what"),
            e.get("affected"),
            e.get("impact"),
            e.get("requirements"),
            e.get("status"),
        ])
    lines.append(table(
        ["Репозиторий", "Что внутри", "Охват / версии", "Импакт / приоритеты",
         "Что нужно для эксплуатации", "Статус"], rows))
    lines.append("")
    lines.append("## 4. Дополнительные PoC и инструменты эксплуатации")
    lines.append("")
    rows = []
    for e in tools:
        rows.append([
            repo_link(e),
            e.get("what"),
            e.get("affected"),
            e.get("impact"),
            e.get("requirements"),
            e.get("status"),
        ])
    lines.append(table(
        ["Репозиторий", "Что эксплуатирует", "Версии / условия", "Импакт",
         "Что нужно для эксплуатации", "Статус"], rows))
    lines.append("")
    lines.append("## Примечания")
    lines.append("")
    lines.append("- Все ссылки ведут на публичные репозитории GitHub (`https://github.com/sweetpotatohack/<repo>`).")
    lines.append("- Private-агрегатор `2shell-2026` содержит общий каталог 20 семейств / 49 CVE / 11 KEV; публичные per-CVE репозитории перечислены в разделе 2.")
    lines.append("- Данные индекса лежат в [`data/pocs.json`](data/pocs.json); таблица в README генерируется командой `python3 scripts/render_readme.py`.")
    lines.append("- Windows-only CVE из `ad-vulns-2025-2026` требуют Windows Server VM; в Linux Docker они не воспроизводятся (статус research-only).")
    lines.append("- DoS-векторы в собственных лабах не тестируются (в частности, в `iis-cve-2025-2026` и 389ds SASL CVE).")
    lines.append("")
    lines.append("## Лицензия")
    lines.append("")
    lines.append("MIT (см. [`LICENSE`](LICENSE)). Материалы предоставлены для авторизованного тестирования и обучения.")
    lines.append("")
    open(README, "w", encoding="utf-8").write("\n".join(lines))
    print(f"wrote {README}: {len(lines)} lines")


if __name__ == "__main__":
    main()
