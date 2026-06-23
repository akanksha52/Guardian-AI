from guardian.audit.ledger import AuditLedger
from guardian.store import Store


def _ledger(tmp_path) -> tuple[Store, AuditLedger]:
    store = Store(str(tmp_path / "audit.db"))
    return store, AuditLedger(store.conn)


def test_chain_is_intact_after_appends(tmp_path):
    store, ledger = _ledger(tmp_path)
    for i in range(5):
        ledger.append({"decision": "PROCEED", "incident_id": f"INC-{i}"}, timestamp=f"2026-01-0{i+1}")
    ok, bad = ledger.verify_chain()
    assert ok is True
    assert bad is None
    store.close()


def test_links_reference_previous_hash(tmp_path):
    store, ledger = _ledger(tmp_path)
    ledger.append({"decision": "PROCEED"}, timestamp="2026-01-01")
    ledger.append({"decision": "BLOCK"}, timestamp="2026-01-02")
    entries = ledger.all()
    assert entries[1]["prev_hash"] == entries[0]["entry_hash"]
    store.close()


def test_tampering_is_detected(tmp_path):
    store, ledger = _ledger(tmp_path)
    for i in range(4):
        ledger.append({"decision": "BLOCK", "incident_id": f"INC-{i}"}, timestamp=f"2026-01-0{i+1}")
    assert ledger.verify_chain() == (True, None)

    ledger.tamper_for_demo(1, "PROCEED")
    ok, bad = ledger.verify_chain()
    assert ok is False
    assert bad == 1
    store.close()
