"""The dashboard in a real browser. Runs when Playwright is installed, as it is in CI."""

import os
import threading

import pytest
import waitress

from beaconhunter.server import create_app
from beaconhunter.session import Session
from beaconhunter.store import Store

from .helpers import steps
from .test_program import row
from .test_reading import CONN, HEAD

sync_api = pytest.importorskip("playwright.sync_api")
axe = pytest.importorskip("axe_playwright_python.sync_playwright")


@pytest.fixture(scope="module")
def browser():
    with sync_api.sync_playwright() as play:
        running = play.chromium.launch(executable_path=os.environ.get("CHROMIUM_PATH"))
        yield running
        running.close()


@pytest.fixture
def address():
    session = Session(Store())
    server = waitress.create_server(create_app(session), host="127.0.0.1", port=0)
    threading.Thread(target=server.run, daemon=True).start()
    yield f"http://127.0.0.1:{server.effective_port}"
    session.close()
    server.close()


@pytest.fixture
def page(browser, address):
    context = browser.new_context(viewport={"width": 1440, "height": 900}, reduced_motion="reduce", accept_downloads=True)
    tab = context.new_page()
    problems = []
    tab.on("pageerror", lambda error: problems.append(str(error)))
    tab.on("console", lambda entry: problems.append(entry.text) if entry.type == "error" else None)
    tab.goto(address)
    yield tab
    context.close()
    assert not problems


def accessible(page):
    found = axe.Axe().run(page).response["violations"]
    assert not found, [(item["id"], [node["target"] for node in item["nodes"]]) for item in found]


def play_demo(page):
    page.get_by_role("button", name="Play the demo day").click()
    sync_api.expect(page.locator(".suspect")).to_have_count(5, timeout=60_000)


def test_from_start_to_report(page, tmp_path):
    accessible(page)
    play_demo(page)
    sync_api.expect(page.locator("#note")).to_contain_text("PRINTER-1")
    page.locator(".suspect", has_text="PC-14").click()
    sync_api.expect(page.locator("#detail")).to_contain_text("193 times in 14 hours")
    accessible(page)
    page.get_by_role("button", name="Investigating", exact=True).click()
    sync_api.expect(page.locator(".suspect", has_text="PC-14")).to_contain_text("Being investigated")
    page.locator(".suspect", has_text="PRINTER-1").click()
    page.get_by_label("Why is it safe?").fill("It checks its ink")
    page.get_by_role("button", name="Trust it").click()
    sync_api.expect(page.locator(".suspect")).to_have_count(4)
    with page.expect_download() as download:
        page.get_by_role("link", name="Download report").click()
    path = tmp_path / "report.html"
    download.value.save_as(path)
    assert "It checks its ink" in path.read_text(encoding="utf-8")


def test_suspects_appear_while_the_day_is_played(browser, address):
    page = browser.new_page()
    page.goto(address)
    page.get_by_role("button", name="Play the demo day").click()
    sync_api.expect(page.locator("#count")).to_have_text("No suspects so far", timeout=30_000)
    page.get_by_label("Speed").select_option("30")
    sync_api.expect(page.locator(".suspect")).to_have_count(1, timeout=30_000)
    page.get_by_role("button", name="Pause").click()
    clock = page.locator("#clock").text_content()
    page.wait_for_timeout(600)
    assert page.locator("#clock").text_content() == clock
    page.get_by_role("button", name="Go to").last.click()
    sync_api.expect(page.locator("#detail h2")).to_contain_text("PC-21")
    page.close()


def test_the_keyboard_is_enough(page):
    page.get_by_role("button", name="Play the demo day").focus()
    page.keyboard.press("Enter")
    sync_api.expect(page.locator(".suspect")).to_have_count(5, timeout=60_000)
    page.locator("#seek").focus()
    page.keyboard.press("Home")
    sync_api.expect(page.locator("#count")).to_have_text("No suspects so far")
    page.keyboard.press("End")
    sync_api.expect(page.locator(".suspect")).to_have_count(5)
    page.locator(".suspect").first.focus()
    page.keyboard.press("Enter")
    sync_api.expect(page.locator("#detail h3").first).to_contain_text("out of 100")


def test_names_from_an_attacker_stay_text(page, tmp_path):
    bad = "<img/src=x/onerror=alert(1)>.evil.example"
    lines = "".join(row(at, f"C{index}") for index, at in enumerate(steps(300)))
    names = "".join(f"1\tC{index}\t10.0.0.5\tx\t{bad}\n" for index in range(len(steps(300))))
    (tmp_path / "conn.log").write_text(HEAD + CONN + lines)
    (tmp_path / "ssl.log").write_text(HEAD + "#fields\tts\tuid\tid.orig_h\tcipher\tserver_name\n" + names)
    page.set_input_files("#files", [tmp_path / "conn.log", tmp_path / "ssl.log"])
    page.locator(".suspect").click(timeout=30_000)
    sync_api.expect(page.locator("#detail h2")).to_contain_text(bad)
    assert page.locator("main img").count() == 0


def test_a_wrong_file_is_explained(page, tmp_path):
    (tmp_path / "holiday.jpg").write_bytes(b"\xff\xd8\xff" * 50)
    page.set_input_files("#files", tmp_path / "holiday.jpg")
    sync_api.expect(page.get_by_role("alert")).to_contain_text("No connections were found", timeout=15_000)
    sync_api.expect(page.get_by_role("button", name="Choose files")).to_be_visible()


def test_an_empty_live_folder_says_that_it_waits(page, tmp_path):
    page.get_by_label("Folder with Zeek logs").fill(str(tmp_path))
    page.get_by_role("button", name="Follow").click()
    sync_api.expect(page.locator("#live")).to_contain_text("Waiting for the first records")
    (tmp_path / "conn.log").write_text(HEAD + CONN + "".join(row(at, f"C{index}") for index, at in enumerate(steps(300))))
    sync_api.expect(page.locator(".suspect")).to_have_count(1, timeout=30_000)
    sync_api.expect(page.locator("#live")).to_contain_text("Following the last 24 hours")


def test_it_fits_a_phone(page):
    page.set_viewport_size({"width": 375, "height": 740})
    assert page.evaluate("document.documentElement.scrollWidth") <= 375
    play_demo(page)
    page.locator(".suspect").first.click()
    assert page.evaluate("document.documentElement.scrollWidth") <= 375
    accessible(page)
