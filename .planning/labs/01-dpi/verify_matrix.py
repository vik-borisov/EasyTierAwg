#!/usr/bin/env python3
"""Reproduce the two preregistered blocks from raw per-attempt evidence."""

import argparse
from collections import Counter
import hashlib
import json
import os
from pathlib import Path
import sys
import tarfile
import tempfile

import check
import quic_version
import run_matrix
import wire_evidence


HERE = Path(__file__).resolve().parent
PROTOCOLS = ("wss", "awg", "quic")
EVIDENCE_ERRORS = (ValueError, KeyError, TypeError, IndexError, OSError, tarfile.TarError)
ENGINE_KEYS = ("version", "binary_sha256", "stock_config_sha256", "config_sha256")
SCOPES = {"wss": "TLS SNI wss.dpi.test, включая обычный HTTPS с тем же именем",
          "awg": "эвристика формата первого сообщения стандартного WireGuard",
          "quic": "класс QUIC отдельного классификатора nDPI, с положительным контролем HTTP/3"}


def registration(root):
    base = root / "registration"
    manifest = check.read(base / "manifest.json")
    check.require(manifest["seeds"] == {str(b): s for b, s in run_matrix.SEEDS.items()} and
                  (manifest["deadline_ns"], manifest["size_per_direction"],
                   manifest["measurement_pairs_per_protocol_per_block"]) == (check.DEADLINE, check.SIZE, 10),
                  "registration parameters differ")
    for block in run_matrix.SEEDS:
        name = f"block-{block}.json"
        data = (base / name).read_bytes()
        check.require(data == run_matrix.encoded(run_matrix.schedule(block)) and
                      hashlib.sha256(data).hexdigest() == manifest["schedules_sha256"][name],
                      f"registration differs: {name}")
    return manifest


def load_slot(raw, slot, engine):
    directory = raw / "trials" / slot["id"]
    if not directory.exists():
        return {**slot, "status": "not_recorded"}
    entry = {**slot, "status": "invalid", "raw": f"trials/{slot['id']}/"}
    try:
        row = check.read(directory / "row.json")
        check.require(all(row.get(k) == v for k, v in slot.items()), "row differs from registered slot")
        observed = check.check_trial(directory, slot)
        if slot["protocol"] == "quic" and not slot["case"].startswith("http-"):
            check.require(observed.get("backend") == "ndpi" and observed.get("rule_id"),
                          "QUIC trial lacks independent nDPI rule identity")
        entry.update(row_sha256=check.file_digest(directory / "row.json"),
                     delivered=observed["delivered"], matched=observed["matched"],
                     drop_proved=observed["drop_proved"], earliest_drop_upper_ns=observed["earliest_drop_upper_ns"],
                     classes=observed["classes"], flows=observed["flows"], policy_sha256=row["policy_sha256"],
                     backend=observed.get("backend", "suricata"), rule_id=observed.get("rule_id") or
                     (9901001 if slot["case"].startswith("http-") else check.SID[slot["protocol"]]),
                     start_ns=row["start"]["mono_ns"], t0_ns=row["t0_ns"], end_ns=row["end"]["mono_ns"])
        check.require(row["arm"] != "off" or not observed["drop_proved"], "OFF produced a blocking verdict")
        if slot["case"] == "overlay":
            app, proto, profile = row["application"], row["protocol"], row["profile"]
            if proto == "wss":
                check.require(profile["sni"] == "wss.dpi.test" and profile["strict_tls"] is True and
                              profile["path"] == "/peer" and profile["ca_sha256"] == engine["test_ca_sha256"]
                              and profile["leaf_sha256"] == engine["test_leaf_sha256"],
                              "wrong SNI, TLS profile or peer certificate")
            elif proto == "awg":
                check.require(profile["initiator_imitation"] == profile["responder_imitation"] == "none"
                              and profile["mtu"] == 1280, "unexpected AWG profile")
            else:
                check.require(profile["uri"] == "quic://198.51.100.2:443" and profile["mtu"] == 1280,
                              "unexpected QUIC profile")
            routes = []
            addresses = ["192.0.2.1", "198.51.100.2"]
            check.require([row["client_ip"], row["server_ip"]] == addresses and row["server_port"] == 443,
                          "wrong outer endpoints")
            for idx, gateway in enumerate(("192.0.2.2", "198.51.100.1")):
                records = check.read(directory / f"underlay-{idx}.json")
                check.require(len(records) == 1, "ambiguous underlay route")
                rt = {k: records[0][k] for k in ("dst", "gateway", "dev", "prefsrc")}
                check.require(rt == {"dst": addresses[1-idx], "gateway": gateway,
                                     "dev": "dpi-link", "prefsrc": addresses[idx]},
                              "unexpected routed underlay")
                routes.append(rt)
            tunnels = [[peer["tunnel_type"] for peer in node] for node in app["tunnels"]]
            actual = proto if tunnels == [[proto], [proto]] else None
            entry.update(profile=profile, underlay=routes, actual_transport=actual,
                         stage=app["stage"], observed_stages=app["observed_stages"],
                         receiver_evidence={k: app[k] for k in ("a_to_b", "b_to_a") if k in app},
                         failure_ns=app.get("failure_ns"))
            if proto == "quic":
                entry["quic"] = quic_version.read_version(directory, row)
                check.require(not entry["delivered"] or entry["quic"]["negotiated_version"] is not None,
                              "delivered QUIC version not independently established")
        entry["status"] = "valid"
    except EVIDENCE_ERRORS as error:
        entry["error"] = str(error).replace(str(raw), f"block-{slot['block']}")
    return entry


def read_block(root, number, group, pilot, gate_errors):
    slots = [s for s in run_matrix.schedule(number) if s["protocol"] in run_matrix.GROUPS[group]]
    target = root / group / f"block-{number}"
    result = {"block": number, "group": group, "seed": run_matrix.SEEDS[number],
              "errors": list(gate_errors), "slots": []}
    if not target.exists():
        result["errors"].append("block was not started")
        result["slots"] = [{**slot, "status": "not_recorded"} for slot in slots]
        return result
    try:
        with check.evidence_directory(target) as raw:
            engine = {}
            try:
                manifest = check.verify_run(raw)
                engine = manifest["engine"]
                result["raw_manifest_sha256"] = check.file_digest(raw / "manifest.json")
                check.require(manifest["schedule"] == slots, "guest did not execute preregistered schedule")
                check.require(pilot is not None and manifest["inputs"] == pilot["inputs"] and
                              all(engine[k] == pilot["engine"][k] for k in ENGINE_KEYS),
                              "block inputs or engine differ from accepted pilot")
            except EVIDENCE_ERRORS as error:
                result["errors"].append(str(error).replace(str(raw), f"block-{number}"))
            result["slots"] = [load_slot(raw, slot, engine) for slot in slots]
            timed = [s for s in result["slots"] if "start_ns" in s]
            if any(a["end_ns"] > b["start_ns"] for a,b in zip(timed, timed[1:])):
                result["errors"].append("monotonic trial windows contradict registered sequence")
    except EVIDENCE_ERRORS as error:
        result["errors"].append("unreadable block: " + str(error).replace(str(target), f"block-{number}"))
        result["slots"] = [{**slot, "status": "unavailable"} for slot in slots]
    if result["errors"]:
        for slot in result["slots"]:
            if slot["status"] == "valid":
                slot.update(status="invalid", error="block verification failed; see block errors",
                            independently_checked=True)
    return result


def summarize(block, proto):
    rows = [s for s in block["slots"] if s["protocol"] == proto]
    controls = [s for s in rows if s["case"] != "overlay"]
    measured = [s for s in rows if s["case"] == "overlay"]
    pairs = {}
    for slot in measured:
        pairs.setdefault(slot["pair"], {})[slot["arm"]] = slot
    categories = Counter()
    for pair in pairs.values():
        off, on = pair["off"], pair["on"]
        if off["status"] == on["status"] == "valid" and (
                off["profile"] != on["profile"] or off["underlay"] != on["underlay"]):
            for row in (off, on):
                row.update(status="invalid", error="conditions changed within pair")
        if off["status"] != "valid" or on["status"] != "valid":
            categories["incomplete"] += 1
        elif off["delivered"] and not on["delivered"]:
            categories["off_only_attributed" if on["drop_proved"] else "off_only_unattributed"] += 1
        elif on["delivered"] and not off["delivered"]:
            categories["on_only"] += 1
        else:
            categories["both_delivered" if on["delivered"] else "neither_delivered"] += 1
    arms = {}
    for arm in ("off", "on"):
        entries = [s for s in measured if s["arm"] == arm]
        valid = [s for s in entries if s["status"] == "valid"]
        arms[arm] = {"registered": len(entries), "valid": len(valid),
                     "delivered": sum(s["delivered"] for s in valid),
                     "invalid": sum(s["status"] in ("invalid", "unavailable") for s in entries),
                     "not_recorded": sum(s["status"] == "not_recorded" for s in entries),
                     "failure_stages": dict(Counter(s["stage"] for s in valid if not s["delivered"])),
                     "classes": sorted({c for s in valid for c in s["classes"]})}
    checks = {p: [s["status"] == "valid" for s in controls if s["position"] == p] for p in ("before", "after")}
    control_count = 2 * (2 + len(check.CASES[proto]))
    complete = (not block["errors"] and all(len(v) == control_count and all(v) for v in checks.values())
                and all(a["valid"] == 10 for a in arms.values()))
    return {"protocol": proto, "arms": arms, "pairs": dict(categories), "complete": complete,
            "controls": {k: {"passed": sum(v), "registered": len(v)} for k,v in checks.items()},
            "reproduced": bool(complete and arms["off"]["delivered"] == 10 and arms["on"]["delivered"] < 10
                               and categories["off_only_attributed"] >= 1)}


def verify(root, pilot_root, quic_pilot):
    registration(root)
    blocks, groups = [], {}
    for group, members in run_matrix.GROUPS.items():
        path = quic_pilot if group == "quic" else pilot_root
        meta = {"profiles": list(members), "backend": "ndpi" if group == "quic" else "suricata"}
        errors, pilot = [], None
        try:
            if not (root / ("registration-"+group)).exists():
                raise ValueError(f"{group} has no approved classifier registration")
            reg = run_matrix.group_registration(root, group)
            meta["registration_sha256"] = check.file_digest(reg / "manifest.json")
            meta["classifier_lock_sha256"] = check.file_digest(reg / "classifier-lock.json")
            if group == "quic":
                lock = check.read(reg / "classifier-lock.json")
                meta["target_rule"] = lock["rule_id"]
                meta["engine_version"] = lock["engine_version"]
            if not path.exists():
                raise ValueError(f"{group} pilot is not available")
            check.verify_pilot(path, protocols=members)
            with check.evidence_directory(path) as raw:
                pilot = check.read(raw / "manifest.json")
                meta["pilot_manifest_sha256"] = check.file_digest(raw / "manifest.json")
                meta["engine"] = {k: pilot["engine"][k] for k in ENGINE_KEYS}
                meta["easytier_sha256"] = pilot["inputs"]["build"]["executables"]
                if group == "quic":
                    check.require(pilot["engine"]["ndpi"]["classifier_lock_sha256"] ==
                                  meta["classifier_lock_sha256"], "nDPI lock differs from subgroup registration")
                    base = groups["wss-awg"].get("easytier_sha256")
                    check.require(base is None or base == meta["easytier_sha256"],
                                  "QUIC and WSS/AWG pilots used different EasyTier binaries")
        except EVIDENCE_ERRORS as error:
            errors.append(str(error).replace(str(path), "pilot-"+group))
        meta["errors"] = errors
        groups[group] = meta
        for b in run_matrix.SEEDS:
            block = read_block(root, b, group, pilot, errors)
            block["summary"] = {p: summarize(block, p) for p in members}
            blocks.append(block)
    verdicts = decisions(blocks)
    return {"schema": 2, "complete": "incomplete" not in verdicts.values(), "decisions": verdicts,
            "scope": "LAB-01, LAB-02; fixed rules; unmodified Linux ARM64 baseline",
            "source": check.REVISION, "groups": groups, "blocks": blocks}


def decisions(blocks):
    verdicts = {}
    for proto in PROTOCOLS:
        both = [b["summary"][proto] for b in blocks if proto in b["summary"]]
        if len(both) != 2 or not all(s["complete"] for s in both):
            decision = "incomplete"
        elif all(s["reproduced"] for s in both):
            decision = "reproduced"
        elif all(s["arms"]["off"]["delivered"] == s["arms"]["on"]["delivered"] == 10 for s in both):
            decision = "no_reproduced_loss"
        else:
            decision = "inconclusive"
        verdicts[proto] = decision
    return verdicts


def render(result):
    names = {"reproduced": "Отказ с подтверждённым действием правила воспроизведён в обоих блоках.",
             "no_reproduced_loss": "Все передачи уложились в дедлайн в обоих режимах.",
             "inconclusive": "Наблюдения не удовлетворяют критерию воспроизводимости в двух блоках.",
             "incomplete": "Данных либо подтверждённых контролей недостаточно."}
    lines = ["# Доставка исходной EasyTierAwg при включении правила DPI", "",
             f"Сборка `{result['source']}`, Linux ARM64. WSS и AWG проверяются через Suricata 8.0.8, "
             "QUIC имеет отдельный профиль nDPI. "
             "В каждой ячейке доставки указаны успехи за 4 с / валидные попытки. "
             "Успех требует по 256 КиБ и проверенному SHA-256 в обе стороны через TUN.", "",
             "| Блок | Протокол | Назначено OFF/ON | Доставлено OFF | Доставлено ON | Невалидные OFF/ON | Без записи OFF/ON | Контроли до, после |",
             "| --- | --- | ---: | ---: | ---: | ---: | ---: | --- |"]
    for block in result["blocks"]:
        for proto in block["summary"]:
            s = block["summary"][proto]
            off, on = s["arms"]["off"], s["arms"]["on"]
            controls = ", ".join(f"{s['controls'][pos]['passed']}/{s['controls'][pos]['registered']}"
                                 for pos in ("before", "after"))
            lines.append(f"| {block['block']} | {proto.upper()} | {off['registered']}/{on['registered']} | "
                         f"{off['delivered']}/{off['valid']} | "
                         f"{on['delivered']}/{on['valid']} | {off['invalid']}/{on['invalid']} | "
                         f"{off['not_recorded']}/{on['not_recorded']} | {controls} |")
    lines += ["", "## Исходы пар OFF и ON", "",
              "Каждая пара входит ровно в один столбец исходов. Пара неполна, если для одной из попыток "
              "нет пригодного наблюдения.", "",
              "| Блок | Протокол | Назначено пар | Доставлено в обоих | Отказ в обоих | Только OFF, "
              "доказан drop | Только OFF, причина не подтверждена | Только ON | Неполные |",
              "| --- | --- | ---: | ---: | ---: | ---: | ---: | ---: | ---: |"]
    outcomes = ("both_delivered", "neither_delivered", "off_only_attributed",
                "off_only_unattributed", "on_only", "incomplete")
    for block in result["blocks"]:
        for proto, summary in block["summary"].items():
            counts = " | ".join(str(summary["pairs"].get(k, 0)) for k in outcomes)
            registered = summary["arms"]["off"]["registered"]
            lines.append(f"| {block['block']} | {proto.upper()} | {registered} | {counts} |")
    lines += ["", "## Выводы по правилам", ""]
    for i, proto in enumerate(PROTOCOLS, 2):
        state = result["decisions"][proto]
        if proto == "quic":
            group = result["groups"]["quic"]
            classifier = f"nDPI {group['engine_version']}, {group['target_rule']}" if "target_rule" in group else "nDPI"
        else:
            classifier = f"Suricata SID {check.SID[proto]}"
        lines += [f"- **{proto.upper()}**, {classifier}. {names[state]} "
                  f"Область вывода — {SCOPES[proto]}. " +
                  (f"Выполнено условие перехода к фазе {i}." if state == "reproduced" else
                   f"Фаза {i} остаётся открытой.")]
    lines += ["", "Общий HTTP-маркер проверяет включение правила на том же маршруте. Обычный HTTP-запрос "
              "проверяет доступность маршрута в обоих режимах.", "",
              "- **WSS.** HTTPS с тем же SNI проверяет охват правила по имени. Два других имени, включая "
              "поддомен, проверяют точное совпадение.",
              "- **AWG.** Штатный WireGuard проверяет распознавание первого сообщения. Нейтральная "
              "UDP-датаграмма той же длины проверяет избирательность признака. Метка `quic` в журнале EVE "
              "описывает мнение парсера. Фактический транспорт устанавливают по узлам и записи обмена.",
              "- **QUIC.** Настоящий HTTP/3 проверяет правило для семейства QUIC. DNS-запрос и ответ на том же "
              "UDP-порту проверяют его избирательность. Общий отказ HTTP/3 и EasyTier ограничивает вывод "
              "семейством QUIC.", "",
              "Для перехода к фазе протокола нужны два полных блока с исправными контролями. "
              "В каждом блоке требуется 10/10 доставок OFF, меньшая доля ON и хотя бы одна пара с "
              "потерей доставки после доказанного сброса пакета целевым правилом.",
              "", "## Наблюдаемые стадии и классы", ""]
    for block in result["blocks"]:
        for proto, summary in block["summary"].items():
            desc = []
            for arm, totals in summary["arms"].items():
                stages = ", ".join(f"{k} ({v})" for k,v in sorted(totals["failure_stages"].items())) or "отказов 0"
                classes = ", ".join(totals["classes"]) or "класс не установлен"
                desc.append(f"{arm.upper()} — {stages}, классификация {classes}")
            lines.append(f"- Блок {block['block']}, {proto.upper()}. " + ". ".join(desc) + ".")
        versions = Counter(s["quic"]["negotiated_version"] for s in block["slots"]
                           if s["status"] == "valid" and s.get("quic", {}).get("negotiated_version"))
        offers = sorted({v for s in block["slots"] if s["status"] == "valid"
                         for v in s.get("quic",{}).get("proposed_versions",[])})
        if block["group"] == "quic":
            lines.append(f"- Блок {block['block']}, QUIC. Предложенные версии — {', '.join(offers) or 'нет данных'}. "
                         f"Подтверждённое согласование — " +
                         (", ".join(f"{k} ({v})" for k,v in sorted(versions.items())) or "нет данных") + ".")
        for error in block["errors"]:
            lines.append(f"- {block['group']}, блок {block['block']}. Ошибка проверки исходных данных — {error}.")
        for slot in block["slots"]:
            if slot["case"] != "overlay" and slot.get("error"):
                lines.append(f"- Контроль `{slot['id']}`. {slot['error']}.")
    lines += ["", "Приёмка изменения в фазах 2–4 требует прироста минимум на 20 п.п. в каждом из двух "
              "сравнений с исходной версией и собственных измерений стоимости на короткой и объёмной "
              "нагрузке чистого маршрута. Текущий пересчёт GSD 014 проверяет методику стоимости. "
              "Для вывода о сети оператора потребуются полевые измерения.", "",
              "[Расчёт стоимости](cost-reference.json) · [Наблюдения, слоты и ошибки](evidence/matrix/verification.json)", ""]
    return "\n".join(lines)


def outputs(root, path, result):
    report = render(result).encode()
    verification = run_matrix.encoded(result)
    hashes = {"verification.json": hashlib.sha256(verification).hexdigest(),
              os.path.relpath(path, root): hashlib.sha256(report).hexdigest()}
    for directory in ("registration", "registration-wss-awg", "registration-quic"):
        if (root / directory).exists():
            for file in sorted((root / directory).iterdir()):
                hashes[str(file.relative_to(root))] = check.file_digest(file)
    for block in result["blocks"]:
        folder = root / block["group"] / f"block-{block['block']}"
        # A verified raw manifest contains the entire evidence index, including
        # per-trial pcaps and EVE. A packed block also has a transport-level digest.
        for name in ("manifest.json", "raw.tar.gz", "SHA256SUMS"):
            file = folder / name
            if file.is_file():
                hashes[str(file.relative_to(root))] = check.file_digest(file)
    manifest = run_matrix.encoded({"schema": 1, "complete": result["complete"], "sha256": hashes})
    sums = {**hashes, "manifest.json": hashlib.sha256(manifest).hexdigest()}
    checksum_file = "".join(f"{digest}  {name}\n" for name,digest in sorted(sums.items())).encode()
    return {path: report, root / "verification.json": verification, root / "manifest.json": manifest,
            root / "SHA256SUMS": checksum_file}


def self_test():
    check.self_test()
    wire_evidence.self_test()
    quic_version.self_test()
    slots = [{**s, "status": "valid", "profile": {"strict": True}, "underlay": ["guest-router"],
              "classes": ["tls"], "stage": "delivered" if s["arm"] == "off" else "peer-not-established",
              "delivered": s["arm"] == "off", "drop_proved": s["arm"] == "on"} for s in run_matrix.schedule(1)]
    block = {"errors": [], "slots": slots}
    audit = lambda: summarize(block, "wss")
    check.require(audit()["reproduced"], "healthy matched pairs did not satisfy rule")
    scoped = [{"summary": {"wss": audit(), "awg": summarize(block, "awg")}} for _ in range(2)]
    check.require(decisions(scoped) == {"wss": "reproduced", "awg": "reproduced", "quic": "incomplete"},
                  "pending independent QUIC profile masked completed groups or was accepted")
    control = next(s for s in slots if s["protocol"] == "wss" and s["position"] == "after")
    control["status"] = "invalid"
    check.require(not audit()["reproduced"] and not audit()["complete"], "bad closing control accepted")
    control["status"] = "valid"
    measured = [s for s in slots if s["protocol"] == "wss" and s["case"] == "overlay"]
    for s in measured:
        s["drop_proved"] = False
    check.require(audit()["pairs"]["off_only_unattributed"] == 10 and not audit()["reproduced"],
                  "uncorroborated drop attributed")
    measured[0]["status"] = "not_recorded"
    check.require(audit()["pairs"]["incomplete"] == 1 and not audit()["complete"], "missing slot counted")
    measured[0]["status"] = "valid"
    measured[0]["underlay"] = ["different-path"]
    check.require(not audit()["complete"] and measured[0]["status"] == "invalid", "changed route accepted")
    with tempfile.TemporaryDirectory() as work:
        folder = Path(work)
        run_matrix.register(folder)
        registration(folder)
        (folder / "registration/block-1.json").write_text("[]")
        try:
            registration(folder)
        except ValueError:
            pass
        else:
            raise AssertionError("changed registration accepted")
    print("PASS: matrix evidence, controls, missing pair, attribution and matching conditions")


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    mode = parser.add_mutually_exclusive_group(required=True)
    mode.add_argument("--self-test", action="store_true")
    mode.add_argument("--write-report", type=Path)
    mode.add_argument("--check-report", type=Path)
    parser.add_argument("--evidence", type=Path)
    parser.add_argument("--pilot", type=Path, default=HERE / "evidence/pilot")
    parser.add_argument("--quic-pilot", type=Path, default=HERE / "evidence/pilot-quic")
    args = parser.parse_args()
    if args.self_test:
        self_test()
        return 0
    if args.evidence is None:
        parser.error("--evidence is required")
    root = args.evidence.resolve()
    report = (args.write_report or args.check_report).resolve()
    if report.is_relative_to(root):
        parser.error("keep REPORT.md outside the raw matrix directory")
    result = verify(root, args.pilot, args.quic_pilot)
    for file, data in outputs(root, report, result).items():
        if args.write_report:
            with tempfile.NamedTemporaryFile(dir=file.parent, delete=False) as out:
                out.write(data)
            Path(out.name).replace(file)
        else:
            check.require(file.read_bytes() == data, f"saved output differs from raw evidence: {file}")
    print(json.dumps({"complete": result["complete"], "decisions": result["decisions"]}))
    return 0 if result["complete"] else 1


if __name__ == "__main__":
    sys.exit(main())
