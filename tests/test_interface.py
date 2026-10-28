"""Exercise workflows against temporary storage without touching lab data."""
from pathlib import Path

import medguard.config as config
from streamlit.testing.v1 import AppTest


def test_pages_and_investigation_workflows(tmp_path, monkeypatch):
    monkeypatch.setattr(config, "DATABASE", tmp_path / "interface.db")
    # ui may already be imported by another test or interactive runner.
    import medguard.ui as ui
    monkeypatch.setattr(ui, "DATABASE", tmp_path / "interface.db")
    root = Path(__file__).resolve().parents[1]
    for page in [root / "app.py", *sorted((root / "pages").glob("*.py"))]:
        app = AppTest.from_file(str(page)).run(timeout=30)
        assert not app.exception, [e.message for e in app.exception]
        if page.name == "app.py":
            app.selectbox[0].set_value("Hourly").run()
            assert app.metric[0].label == "Open findings"
        elif page.name == "1_Event_Explorer.py":
            app.text_input[0].set_value("no-matching-account").run()
            assert len(app.dataframe[0].value) == 0
        elif page.name == "3_Access_Control.py":
            app.button[0].click().run()
            assert app.info
        elif page.name == "4_Alert_Management.py":
            app.multiselect[0].set_value(["Critical"]).run()
            assert app.selectbox
            app.selectbox[-1].set_value("Investigating")
            app.button[0].click().run()
            assert app.selectbox[-1].value == "Investigating"
        assert not app.exception, [e.message for e in app.exception]
