"""Playwright test for interactive question cards in the room view.

Verifies, against the real client JS in a real browser:
  1. An ``application/x-question`` message renders a prompt plus one tappable
     button per option; a malformed payload degrades to readable text.
  2. Tapping an option posts an ordinary ``text/markdown`` reply carrying
     ``reference_mid`` and an ``answer:<qid>:<id>`` machine line.
  3. A double-tap posts once.
  4. The answered state is derived from the reply at render time: a card this
     member has answered reads back as Q&A pairs, and every answerer is named.
  5. ``multi`` stages a selection and sends it as one reply.
  6. ``allow_free_text`` posts the typed text under the reserved ``_free`` id.
  7. Agent-authored payload fields are escaped, never injected.
  8. An answer renders no bubble anywhere in the stream — the card's read-back
     is the only view of one — and an answer carrying an attachment keeps an
     element for the file without the machine line.
  9. Every question has a Skip control: alone it posts ``answer:<qid>:_skip``;
     in a form it stages, settles a required question for Submit, and
     replaces (and is replaced by) a staged choice or typed text.

Harness mirrors tests/test_reply_playwright.py: app.html is rendered with
minimal Jinja2 substitution and served locally, and
``DeadropAPI.sendRoomMessage`` is stubbed in-page to capture its arguments.
"""

import http.server
import json
import pathlib
import re
import socket
import threading
import time

import pytest

from playwright.sync_api import sync_playwright

from deadrop.api import _app_version

pytestmark = pytest.mark.integration

REPO_ROOT = pathlib.Path(__file__).parent.parent
STATIC_DIR = REPO_ROOT / "src" / "deadrop" / "static"
TEMPLATES_DIR = REPO_ROOT / "src" / "deadrop" / "templates"

TEST_HTTP_PORT = 19118

_rendered_app_html: str | None = None


def _build_app_html() -> str:
    global _rendered_app_html
    if _rendered_app_html is not None:
        return _rendered_app_html

    base_html = (TEMPLATES_DIR / "base.html").read_text()
    app_html = (TEMPLATES_DIR / "app.html").read_text()

    title_match = re.search(r"\{% block title %\}(.+?)\{% endblock %\}", app_html, re.DOTALL)
    body_match = re.search(r"\{% block body %\}(.+?)\{% endblock %\}", app_html, re.DOTALL)
    scripts_match = re.search(r"\{% block scripts %\}(.+?)\{% endblock %\}", app_html, re.DOTALL)

    title = title_match.group(1).strip() if title_match else "Deadrop"
    body_content = body_match.group(1) if body_match else ""
    scripts_content = scripts_match.group(1) if scripts_match else ""

    rendered = base_html
    rendered = re.sub(
        r"\{% block title %\}.*?\{% endblock %\}", lambda _: title, rendered, flags=re.DOTALL
    )
    rendered = re.sub(
        r"\{% block body %\}.*?\{% endblock %\}", lambda _: body_content, rendered, flags=re.DOTALL
    )
    rendered = re.sub(
        r"\{% block scripts %\}.*?\{% endblock %\}",
        lambda _: scripts_content,
        rendered,
        flags=re.DOTALL,
    )
    rendered = re.sub(
        r"\{% block head %\}.*?\{% endblock %\}", lambda _: "", rendered, flags=re.DOTALL
    )

    rendered = (
        rendered.replace("{{ slug | tojson if slug else 'null' }}", "null")
        .replace("{{ peer_id | tojson if peer_id is defined and peer_id else 'null' }}", "null")
        .replace("{{ view | tojson if view is defined and view else 'null' }}", "null")
        .replace("{{ room_id | tojson if room_id is defined and room_id else 'null' }}", "null")
        .replace("{{ ROOM_PAGE_SIZE }}", "20")
        # Jinja globals, substituted so the fixture carries values rather than
        # template literals: asset_v lands inside asset URLs, app_version
        # inside the app-version meta tag the shell reads at runtime.
        .replace("{{ asset_v }}", "test")
        .replace("{{ app_version }}", _app_version())
    )

    _rendered_app_html = rendered
    return rendered


class StaticHandler(http.server.BaseHTTPRequestHandler):
    def log_message(self, fmt, *args):
        pass

    def do_GET(self):
        path = self.path.split("?")[0]
        if path in ("/", "/app", "/app/"):
            body_bytes = _build_app_html().encode("utf-8")
            self.send_response(200)
            self.send_header("Content-Type", "text/html; charset=utf-8")
            self.send_header("Content-Length", str(len(body_bytes)))
            self.end_headers()
            self.wfile.write(body_bytes)
            return
        if path.startswith("/static/"):
            rel = path[len("/static/") :]
            file_path = STATIC_DIR / rel
            if file_path.exists() and file_path.is_file():
                data = file_path.read_bytes()
                ct = {
                    ".js": "application/javascript",
                    ".css": "text/css",
                    ".html": "text/html",
                }.get(file_path.suffix, "application/octet-stream")
                self.send_response(200)
                self.send_header("Content-Type", ct)
                self.send_header("Content-Length", str(len(data)))
                self.end_headers()
                self.wfile.write(data)
                return
        self.send_response(404)
        self.end_headers()


def start_static_server(port: int = TEST_HTTP_PORT):
    server = http.server.HTTPServer(("127.0.0.1", port), StaticHandler)
    t = threading.Thread(target=server.serve_forever, daemon=True)
    t.start()
    for _ in range(50):
        try:
            s = socket.create_connection(("127.0.0.1", port), timeout=0.2)
            s.close()
            break
        except (ConnectionRefusedError, OSError):
            time.sleep(0.1)
    return server


@pytest.fixture(scope="module")
def server():
    http_server = start_static_server()
    yield f"http://127.0.0.1:{TEST_HTTP_PORT}"
    http_server.shutdown()


QUESTION_MID = "0192a000-0000-7000-8000-000000000001"
MULTI_MID = "0192a000-0000-7000-8000-000000000002"
BROKEN_MID = "0192a000-0000-7000-8000-000000000003"
FORM_MID = "0192a000-0000-7000-8000-000000000004"
BROKEN_FORM_MID = "0192a000-0000-7000-8000-000000000005"
ANSWER_MID = "0192a000-0000-7000-8000-00000000000a"

# Mids for the seeded streams the collapse cases need, where what sits
# between a question and its answer is the whole point.
SEEDED_QUESTION_MID = "0192a000-0000-7000-8000-000000000011"
SEEDED_ANSWER_MID = "0192a000-0000-7000-8000-000000000012"
SEEDED_OTHER_MID = "0192a000-0000-7000-8000-000000000013"
SEEDED_CHATTER_MID = "0192a000-0000-7000-8000-000000000014"

FORM_ANSWER_BODY = (
    "\u25b8 Deploy when? \u2014 Monday morning\n"
    "\u25b8 Who reviews? \u2014 Sean, Fritz\n"
    "\u25b8 Anything to add? \u2014 watch the queue\n"
    "answer:q-when:monday\n"
    "answer:q-who:sean,fritz\n"
    "answer:q-note:_free"
)

SETUP_ROOM_JS = """
    () => {
        credentials = {id: 'alice-id', secret: 'alice-secret', ns: 'test-ns'};
        currentRoomId = 'room-test';
        roomMembers = {
            'alice-id': {display_name: 'Alice'},
            'bob-id': {display_name: 'Bob'},
        };
        roomHasOlderMessages = false;
        window.__question = {
            qid: 'q-deploy',
            prompt: 'Deploy tonight or Monday?',
            options: [
                {id: 'tonight', label: 'Tonight', description: 'After bedtime'},
                {id: 'monday', label: 'Monday morning'},
            ],
            allow_free_text: true,
            multi: false,
        };
        window.__multi = {
            qid: 'q-review',
            prompt: 'Who should review?',
            options: [
                {id: 'sean', label: 'Sean'},
                {id: 'nobody', label: 'Nobody'},
            ],
            allow_free_text: false,
            multi: true,
        };
        window.__form = {
            title: 'Ship checklist',
            questions: [
                {qid: 'q-when', prompt: 'Deploy when?',
                 options: [{id: 'tonight', label: 'Tonight'},
                           {id: 'monday', label: 'Monday morning'}]},
                {qid: 'q-who', prompt: 'Who reviews?', multi: true,
                 options: [{id: 'sean', label: 'Sean'}, {id: 'fritz', label: 'Fritz'}]},
                {qid: 'q-note', prompt: 'Anything to add?', optional: true,
                 allow_free_text: true, options: [{id: 'no', label: 'Nothing'}]},
            ],
        };
        window.__brokenForm = {
            title: 'Half-built',
            questions: [
                {qid: 'q-ok', prompt: 'A real question', options: [{id: 'y', label: 'Yes'}]},
                {qid: 'q-bad', prompt: 'No options here', options: []},
            ],
        };
        roomMessages = [
            {mid: '0192a000-0000-7000-8000-000000000001', room_id: 'room-test',
             from_id: 'bob-id', body: JSON.stringify(window.__question),
             content_type: 'application/x-question',
             created_at: '2026-08-01T10:00:00Z'},
            {mid: '0192a000-0000-7000-8000-000000000002', room_id: 'room-test',
             from_id: 'bob-id', body: JSON.stringify(window.__multi),
             content_type: 'application/x-question',
             created_at: '2026-08-01T10:01:00Z'},
            {mid: '0192a000-0000-7000-8000-000000000003', room_id: 'room-test',
             from_id: 'bob-id',
             body: JSON.stringify({prompt: 'No options here', options: []}),
             content_type: 'application/x-question',
             created_at: '2026-08-01T10:02:00Z'},
            {mid: '0192a000-0000-7000-8000-000000000004', room_id: 'room-test',
             from_id: 'bob-id', body: JSON.stringify(window.__form),
             content_type: 'application/x-question',
             created_at: '2026-08-01T10:03:00Z'},
            {mid: '0192a000-0000-7000-8000-000000000005', room_id: 'room-test',
             from_id: 'bob-id', body: JSON.stringify(window.__brokenForm),
             content_type: 'application/x-question',
             created_at: '2026-08-01T10:04:00Z'},
        ];
        document.getElementById('view-room-chat').classList.remove('hidden');
        window.__sent = [];
        DeadropAPI.sendRoomMessage = async (creds, roomId, body, ct, refMid) => {
            window.__sent.push({body, content_type: ct, reference_mid: refMid});
            await new Promise(r => setTimeout(r, 50));
            return {mid: '0192a000-0000-7000-8000-00000000000a', room_id: roomId,
                    from_id: creds.id, body, content_type: ct,
                    reference_mid: refMid, created_at: '2026-08-01T10:03:00Z'};
        };
        renderRoomMessages({skipReadCursor: true});
    }
"""


@pytest.fixture
def page(server):
    with sync_playwright() as p:
        browser = p.chromium.launch(headless=True)
        context = browser.new_context(viewport={"width": 390, "height": 844})
        pg = context.new_page()
        pg.goto(server)
        pg.wait_for_load_state("networkidle")
        pg.wait_for_function("typeof answerQuestion === 'function'", timeout=10000)
        pg.evaluate(SETUP_ROOM_JS)
        yield pg
        browser.close()


def _card(page, mid):
    return page.locator(f'.room-message[data-mid="{mid}"] .question-card')


class TestQuestionRendering:
    def test_question_renders_prompt_and_option_buttons(self, page):
        card = _card(page, QUESTION_MID)
        assert card.count() == 1
        assert card.get_attribute("data-qid") == "q-deploy"
        assert card.locator(".question-prompt").inner_text() == "Deploy tonight or Monday?"

        options = card.locator(".question-option")
        assert options.count() == 2
        assert options.nth(0).locator(".question-option-label").inner_text() == "Tonight"
        assert options.nth(0).locator(".question-option-desc").inner_text() == "After bedtime"
        assert options.nth(1).locator(".question-option-label").inner_text() == "Monday morning"

        # The raw JSON never reaches the reader.
        assert "qid" not in card.inner_text()

    def test_option_targets_are_at_least_44px_tall(self, page):
        """Phone-first: the tap target is a thumb, not a cursor."""
        heights = page.eval_on_selector_all(
            f'.room-message[data-mid="{QUESTION_MID}"] .question-option',
            "els => els.map(e => e.getBoundingClientRect().height)",
        )
        assert heights and all(h >= 44 for h in heights), heights

    def test_malformed_payload_degrades_to_text(self, page):
        """No card, no raw JSON — the prompt survives as plain text."""
        msg = page.locator(f'.room-message[data-mid="{BROKEN_MID}"]')
        assert msg.locator(".question-card").count() == 0
        body = msg.locator(".message-body").inner_text()
        assert "No options here" in body
        assert "{" not in body

    def test_payload_fields_are_escaped(self, page):
        page.evaluate("""() => {
            roomMessages[0].body = JSON.stringify({
                qid: 'q-xss', prompt: '<img src=x onerror="window.__pwned=1">pick',
                options: [{id: 'a', label: '<b>bold</b>'}],
            });
            renderRoomMessages({skipReadCursor: true});
        }""")
        card = _card(page, QUESTION_MID)
        assert "<img" in card.locator(".question-prompt").inner_text()
        assert "<b>bold</b>" in card.locator(".question-option-label").inner_text()
        assert page.evaluate("document.querySelector('.question-card img') === null")
        assert page.evaluate("document.querySelector('.question-card b') === null")
        assert page.evaluate("window.__pwned || 0") == 0


class TestAnswering:
    def test_tap_posts_a_plain_reply_with_machine_line(self, page):
        _card(page, QUESTION_MID).locator('.question-option[data-option-id="monday"]').click()
        page.wait_for_function("window.__sent.length === 1", timeout=5000)

        sent = page.evaluate("window.__sent[0]")
        assert sent["content_type"] == "text/markdown"
        assert sent["reference_mid"] == QUESTION_MID
        assert sent["body"] == "\u25b8 Monday morning\nanswer:q-deploy:monday"

    def test_double_tap_posts_once(self, page):
        opt = _card(page, QUESTION_MID).locator('.question-option[data-option-id="tonight"]')
        opt.dispatch_event("click")
        opt.dispatch_event("click")
        page.wait_for_timeout(400)
        assert page.evaluate("window.__sent.length") == 1

    def test_answered_state_is_derived_from_the_reply(self, page):
        _card(page, QUESTION_MID).locator('.question-option[data-option-id="tonight"]').click()
        page.wait_for_function(f"roomMessages.some(m => m.mid === '{ANSWER_MID}')", timeout=5000)
        page.wait_for_timeout(200)

        card = _card(page, QUESTION_MID)
        assert "answered" in (card.get_attribute("class") or "")
        assert "question-readback" in (card.get_attribute("class") or "")

        # The question and the answer given for it, as one line.
        line = card.locator(".question-qa-line")
        assert line.count() == 1
        assert line.get_attribute("data-qid") == "q-deploy"
        assert line.locator(".question-qa-prompt").inner_text() == "Deploy tonight or Monday?"
        assert line.locator(".question-qa-answer").inner_text() == "Tonight"
        assert "Answered by You" in card.locator(".question-answered-by").inner_text()

        # Answering is over: no buttons to press, no free-text row.
        assert card.locator(".question-option").count() == 0
        assert card.locator(".question-free-text").count() == 0

    def test_another_members_answer_is_attributed(self, page):
        """The answered view is a stream read — any member's reply counts."""
        page.evaluate("""() => {
            roomMessages.push({
                mid: '0192a000-0000-7000-8000-0000000000bb', room_id: 'room-test',
                from_id: 'bob-id', content_type: 'text/markdown',
                reference_mid: '0192a000-0000-7000-8000-000000000001',
                body: '\\u25b8 Monday morning\\nanswer:q-deploy:monday',
                created_at: '2026-08-01T10:05:00Z'});
            renderRoomMessages({skipReadCursor: true});
        }""")
        card = _card(page, QUESTION_MID)
        assert (
            "Bob"
            in card.locator(
                '.question-option[data-option-id="monday"] .question-option-who'
            ).inner_text()
        )
        assert "Answered by Bob" in card.locator(".question-answered-by").inner_text()

    def test_reply_with_a_mismatched_qid_is_not_an_answer(self, page):
        page.evaluate("""() => {
            roomMessages.push({
                mid: '0192a000-0000-7000-8000-0000000000cc', room_id: 'room-test',
                from_id: 'bob-id', content_type: 'text/markdown',
                reference_mid: '0192a000-0000-7000-8000-000000000001',
                body: 'answer:q-other:monday',
                created_at: '2026-08-01T10:06:00Z'});
            renderRoomMessages({skipReadCursor: true});
        }""")
        assert "answered" not in (_card(page, QUESTION_MID).get_attribute("class") or "")


class TestMultiAndFreeText:
    def test_multi_stages_a_selection_then_sends_one_reply(self, page):
        card = _card(page, MULTI_MID)
        send = card.locator(".question-multi-send")
        assert send.is_disabled()

        card.locator('.question-option[data-option-id="sean"]').click()
        card.locator('.question-option[data-option-id="nobody"]').click()
        assert "staged" in (
            _card(page, MULTI_MID)
            .locator('.question-option[data-option-id="sean"]')
            .get_attribute("class")
            or ""
        )
        assert page.evaluate("window.__sent.length") == 0

        _card(page, MULTI_MID).locator(".question-multi-send").click()
        page.wait_for_function("window.__sent.length === 1", timeout=5000)
        assert page.evaluate("window.__sent[0].body") == (
            "\u25b8 Sean\n\u25b8 Nobody\nanswer:q-review:sean,nobody"
        )

    def test_multi_toggle_off_removes_the_staged_option(self, page):
        card = _card(page, MULTI_MID)
        card.locator('.question-option[data-option-id="sean"]').click()
        _card(page, MULTI_MID).locator('.question-option[data-option-id="sean"]').click()
        assert _card(page, MULTI_MID).locator(".question-multi-send").is_disabled()

    def test_free_text_posts_under_the_reserved_id(self, page):
        card = _card(page, QUESTION_MID)
        card.locator(".question-free-input").fill("Wednesday, after the audit")
        card.locator(".question-free-send").click()
        page.wait_for_function("window.__sent.length === 1", timeout=5000)
        assert page.evaluate("window.__sent[0].body") == (
            "\u25b8 Wednesday, after the audit\nanswer:q-deploy:_free"
        )

        page.wait_for_timeout(200)
        assert (
            _card(page, QUESTION_MID).locator(".question-qa-answer").inner_text()
            == "Wednesday, after the audit"
        )

    def test_empty_free_text_sends_nothing(self, page):
        card = _card(page, QUESTION_MID)
        card.locator(".question-free-input").fill("   ")
        card.locator(".question-free-send").click()
        page.wait_for_timeout(300)
        assert page.evaluate("window.__sent.length") == 0

    def test_multi_card_has_no_free_text_row(self, page):
        assert _card(page, MULTI_MID).locator(".question-free-text").count() == 0


class TestAnswerQuoting:
    def test_reply_quote_of_a_question_shows_the_prompt_not_json(self, page):
        """A reply quotes the card it points at by its prompt: a question's
        body is JSON, and a quote is chrome, not a payload."""
        reply_mid = "0192a000-0000-7000-8000-0000000000ee"
        page.evaluate(
            """(replyMid) => {
            roomMessages.push({
                mid: replyMid, room_id: 'room-test',
                from_id: 'bob-id', content_type: 'text/markdown',
                reference_mid: '0192a000-0000-7000-8000-000000000001',
                body: 'can this wait until standup?',
                created_at: '2026-08-01T10:07:00Z'});
            renderRoomMessages({skipReadCursor: true});
        }""",
            reply_mid,
        )

        quote = page.locator(f'.room-message[data-mid="{reply_mid}"] .reply-quote-body')
        text = quote.inner_text()
        assert "Deploy tonight or Monday?" in text
        assert "qid" not in text and "{" not in text


def _form(page):
    return _card(page, FORM_MID)


def _next(page):
    _form(page).locator(".question-wizard-next").click()


def _back(page):
    _form(page).locator(".question-wizard-prev").click()


def _shown_qid(page):
    return _form(page).locator(".question-item").get_attribute("data-qid")


def _tap_targets_under_44px(page, mid):
    """Every tappable control in a card, measured; returns the ones too small."""
    return page.evaluate(
        """(mid) => {
            const card = document.querySelector(
                '.room-message[data-mid="' + mid + '"] .question-card');
            const bad = [];
            card.querySelectorAll('button, input').forEach(el => {
                const r = el.getBoundingClientRect();
                if (r.height < 44 || r.width < 44) {
                    bad.push({cls: el.className, w: r.width, h: r.height});
                }
            });
            return bad;
        }""",
        mid,
    )


def _controls_in_card(page, mid):
    """How many tappable controls a card still carries."""
    return page.evaluate(
        """(mid) => document.querySelectorAll(
            '.room-message[data-mid="' + mid + '"] .question-card button,'
            + '.room-message[data-mid="' + mid + '"] .question-card input').length""",
        mid,
    )


def _stage_all(page):
    """Answer every question, paging through the wizard. Ends on review."""
    _form(page).locator('.question-item[data-qid="q-when"] [data-option-id="monday"]').click()
    _next(page)
    _form(page).locator('.question-item[data-qid="q-who"] [data-option-id="sean"]').click()
    _form(page).locator('.question-item[data-qid="q-who"] [data-option-id="fritz"]').click()
    _next(page)
    _form(page).locator('.question-item[data-qid="q-note"] .question-free-input').fill(
        "watch the queue"
    )
    _next(page)


class TestFormRendering:
    def test_form_renders_one_question_at_a_time_with_arrow_nav(self, page):
        form = _form(page)
        assert form.count() == 1
        assert "question-form" in (form.get_attribute("class") or "")
        assert "question-wizard" in (form.get_attribute("class") or "")
        assert form.locator(".question-title").inner_text() == "Ship checklist"
        # One card, one question. The rest of the stack is behind the arrows.
        assert form.locator(".question-item").count() == 1
        assert _shown_qid(page) == "q-when"
        assert form.locator(".question-prompt").inner_text() == "Deploy when?"
        assert form.locator(".question-wizard-nav").count() == 1
        # Submit belongs to the review step, not to a question step.
        assert form.locator(".question-form-submit").count() == 0
        # No per-question send button: the form submits once.
        assert form.locator(".question-multi-send").count() == 0

    def test_progress_names_the_step_and_required_items_are_marked(self, page):
        form = _form(page)
        assert form.locator(".question-form-progress").inner_text() == "Question 1 of 3"
        assert form.locator(".question-item.unanswered").count() == 1

        _next(page)
        assert _form(page).locator(".question-form-progress").inner_text() == "Question 2 of 3"

        _next(page)
        form = _form(page)
        assert form.locator(".question-form-progress").inner_text() == "Question 3 of 3"
        # The optional question is not an open slot.
        assert form.locator(".question-item.unanswered").count() == 0
        assert "OPTIONAL" in form.locator('.question-item[data-qid="q-note"]').inner_text()

    def test_every_tappable_control_clears_44px_on_every_step(self, page):
        """Sean answers these with a thumb at 390px: measure the boxes, on
        each step including review, rather than eyeballing a screenshot."""
        assert page.viewport_size == {"width": 390, "height": 844}
        for expected in ("Question 1 of 3", "Question 2 of 3", "Question 3 of 3"):
            assert expected in _form(page).locator(".question-form-progress").inner_text()
            assert _tap_targets_under_44px(page, FORM_MID) == []
            _next(page)
        # The review step's Submit and its jump-back lines are targets too.
        assert "Review" in _form(page).locator(".question-form-progress").inner_text()
        assert _form(page).locator(".question-form-submit").count() == 1
        assert _form(page).locator(".question-review-line").count() == 3
        assert _tap_targets_under_44px(page, FORM_MID) == []

    def test_tap_targets_hold_up_in_landscape(self, page):
        page.set_viewport_size({"width": 844, "height": 390})
        page.wait_for_timeout(100)
        assert _tap_targets_under_44px(page, FORM_MID) == []
        _next(page)
        assert _tap_targets_under_44px(page, FORM_MID) == []

    def test_nav_sits_at_the_foot_of_the_card(self, page):
        """Thumb zone: the arrows are the last thing in the card, below the
        options, not stranded above them."""
        assert (
            page.eval_on_selector(
                f'.room-message[data-mid="{FORM_MID}"] .question-card',
                "c => c.lastElementChild.className",
            )
            == "question-wizard-nav"
        )
        boxes = page.evaluate(
            f"""() => {{
                const card = document.querySelector(
                    '.room-message[data-mid="{FORM_MID}"] .question-card');
                const opts = [...card.querySelectorAll('.question-option')];
                const nav = card.querySelector('.question-wizard-nav');
                return {{
                    lastOption: Math.max(...opts.map(o => o.getBoundingClientRect().bottom)),
                    navTop: nav.getBoundingClientRect().top,
                }};
            }}"""
        )
        assert boxes["navTop"] >= boxes["lastOption"]

    def test_a_form_with_one_malformed_question_degrades_to_text(self, page):
        """Dropping the bad entry would leave a watcher waiting on a qid that
        was never rendered, so the whole payload falls back."""
        msg = page.locator(f'.room-message[data-mid="{BROKEN_FORM_MID}"]')
        assert msg.locator(".question-card").count() == 0
        body = msg.locator(".message-body").inner_text()
        assert "Half-built" in body and "A real question" in body
        assert "{" not in body and "qid" not in body


class TestFormStaging:
    def test_tapping_stages_without_posting(self, page):
        _form(page).locator('.question-item[data-qid="q-when"] [data-option-id="monday"]').click()
        form = _form(page)
        assert page.evaluate("window.__sent.length") == 0
        assert "staged" in (
            form.locator(
                '.question-item[data-qid="q-when"] [data-option-id="monday"]'
            ).get_attribute("class")
            or ""
        )
        assert "unanswered" not in (
            form.locator('.question-item[data-qid="q-when"]').get_attribute("class") or ""
        )

    def test_single_select_question_in_a_form_replaces_its_choice(self, page):
        _form(page).locator('.question-item[data-qid="q-when"] [data-option-id="monday"]').click()
        _form(page).locator('.question-item[data-qid="q-when"] [data-option-id="tonight"]').click()
        form = _form(page)
        item = form.locator('.question-item[data-qid="q-when"]')
        assert "staged" in (item.locator('[data-option-id="tonight"]').get_attribute("class") or "")
        assert "staged" not in (
            item.locator('[data-option-id="monday"]').get_attribute("class") or ""
        )
        assert form.locator(".question-item").count() == 1

    def test_multi_question_in_a_form_toggles(self, page):
        who = '.question-item[data-qid="q-who"]'
        _next(page)
        _form(page).locator(f'{who} [data-option-id="sean"]').click()
        _form(page).locator(f'{who} [data-option-id="fritz"]').click()
        assert _form(page).locator(f"{who} .question-option.staged").count() == 2
        _form(page).locator(f'{who} [data-option-id="sean"]').click()
        assert _form(page).locator(f"{who} .question-option.staged").count() == 1

    def test_free_text_stages_and_keeps_focus(self, page):
        _next(page)
        _next(page)
        inp = _form(page).locator('.question-item[data-qid="q-note"] .question-free-input')
        inp.click()
        inp.type("watch the queue")
        assert page.evaluate("document.activeElement.className") == "question-free-input"
        assert _form(page).locator(".question-form-progress").inner_text() == "Question 3 of 3"
        assert page.evaluate("window.__sent.length") == 0

    def test_staged_state_survives_a_reload(self, page):
        """Sean's ask: choose now, lock the phone, come back to the choices."""
        _stage_all(page)
        assert (
            _form(page).locator(".question-form-progress").inner_text()
            == "Review \u00b7 3 of 3 chosen"
        )

        page.reload()
        page.wait_for_load_state("networkidle")
        page.wait_for_function("typeof submitQuestionForm === 'function'", timeout=10000)
        page.evaluate(SETUP_ROOM_JS)

        # The step is page state and resets to the first question; the staged
        # answers are persisted and are all still there.
        form = _form(page)
        assert form.locator(".question-form-progress").inner_text() == "Question 1 of 3"
        assert "staged" in (
            form.locator(
                '.question-item[data-qid="q-when"] [data-option-id="monday"]'
            ).get_attribute("class")
            or ""
        )
        _next(page)
        assert _form(page).locator(".question-option.staged").count() == 2
        _next(page)
        assert _form(page).locator(".question-free-input").input_value() == "watch the queue"
        _next(page)
        assert _form(page).locator(".question-form-submit").is_enabled()


class TestFormWizardNav:
    def test_next_and_back_walk_the_stack(self, page):
        assert _shown_qid(page) == "q-when"
        _next(page)
        assert _shown_qid(page) == "q-who"
        assert _form(page).locator(".question-prompt").inner_text() == "Who reviews?"
        _next(page)
        assert _shown_qid(page) == "q-note"
        _back(page)
        assert _shown_qid(page) == "q-who"
        _back(page)
        assert _shown_qid(page) == "q-when"

    def test_back_is_disabled_on_the_first_question(self, page):
        assert _form(page).locator(".question-wizard-prev").is_disabled()
        _next(page)
        assert _form(page).locator(".question-wizard-prev").is_enabled()

    def test_next_is_not_gated_on_answering(self, page):
        """The gate is Submit: a question can be paged past and answered on
        the way back."""
        assert _form(page).locator(".question-wizard-next").is_enabled()
        _next(page)
        assert _shown_qid(page) == "q-who"
        assert page.evaluate("window.__sent.length") == 0

    def test_a_staged_choice_is_still_there_when_you_navigate_back(self, page):
        _form(page).locator('.question-item[data-qid="q-when"] [data-option-id="monday"]').click()
        _next(page)
        _form(page).locator('.question-item[data-qid="q-who"] [data-option-id="fritz"]').click()
        _back(page)

        item = _form(page).locator('.question-item[data-qid="q-when"]')
        assert "staged" in (item.locator('[data-option-id="monday"]').get_attribute("class") or "")
        assert item.locator('[data-option-id="monday"]').get_attribute("aria-pressed") == "true"
        assert "unanswered" not in (item.get_attribute("class") or "")
        # Forward again and the other question's choice survived too.
        _next(page)
        assert "staged" in (
            _form(page)
            .locator('.question-item[data-qid="q-who"] [data-option-id="fritz"]')
            .get_attribute("class")
            or ""
        )
        assert page.evaluate("window.__sent.length") == 0

    def test_typed_free_text_is_still_there_when_you_navigate_back(self, page):
        _next(page)
        _next(page)
        _form(page).locator(".question-free-input").fill("watch the queue")
        _back(page)
        assert _shown_qid(page) == "q-who"
        _next(page)
        assert _form(page).locator(".question-free-input").input_value() == "watch the queue"

    def test_review_is_the_step_after_the_last_question(self, page):
        assert _form(page).locator(".question-wizard-next").inner_text() == "Next \u203a"
        _next(page)
        _next(page)
        assert _form(page).locator(".question-wizard-next").inner_text() == "Review \u203a"
        _next(page)

        form = _form(page)
        assert form.locator(".question-item").count() == 0
        assert form.locator(".question-review-line").count() == 3
        assert form.locator(".question-form-submit").count() == 1
        assert form.locator(".question-wizard-next").count() == 0
        # Back out of review and you land on the last question.
        _back(page)
        assert _shown_qid(page) == "q-note"

    def test_a_review_line_jumps_back_to_its_question(self, page):
        _next(page)
        _next(page)
        _next(page)
        _form(page).locator('.question-review-line[data-qid="q-who"]').click()
        assert _shown_qid(page) == "q-who"
        assert _form(page).locator(".question-form-progress").inner_text() == "Question 2 of 3"


class TestFormReviewAndSubmit:
    def test_submit_is_gated_on_every_required_question(self, page):
        for _ in range(3):
            _next(page)
        submit = _form(page).locator(".question-form-submit")
        assert submit.is_disabled()
        assert submit.inner_text() == "2 left to choose"

        _form(page).locator('.question-review-line[data-qid="q-when"]').click()
        _form(page).locator('[data-option-id="monday"]').click()
        for _ in range(3):
            _next(page)
        assert _form(page).locator(".question-form-submit").inner_text() == "1 left to choose"
        assert _form(page).locator(".question-form-submit").is_disabled()

        _form(page).locator('.question-review-line[data-qid="q-who"]').click()
        _form(page).locator('[data-option-id="sean"]').click()
        _next(page)
        _next(page)
        submit = _form(page).locator(".question-form-submit")
        assert submit.is_enabled()
        # The optional question is still unanswered, and that is allowed.
        assert submit.inner_text() == "Submit 2 answers"

    def test_review_pane_lists_each_prompt_and_its_choice(self, page):
        _form(page).locator('.question-item[data-qid="q-when"] [data-option-id="monday"]').click()
        _next(page)
        _form(page).locator('.question-item[data-qid="q-who"] [data-option-id="sean"]').click()
        _form(page).locator('.question-item[data-qid="q-who"] [data-option-id="fritz"]').click()
        _next(page)
        _next(page)

        lines = _form(page).locator(".question-review-line")
        assert lines.count() == 3
        assert lines.nth(0).locator(".question-review-prompt").inner_text() == "Deploy when?"
        assert lines.nth(0).locator(".question-review-answer").inner_text() == "Monday morning"
        assert lines.nth(1).locator(".question-review-answer").inner_text() == "Sean, Fritz"
        # Unanswered and optional reads as skipped, not as a hole.
        assert lines.nth(2).locator(".question-review-answer").inner_text() == "Skipped"
        assert "missing" in (
            lines.nth(2).locator(".question-review-answer").get_attribute("class") or ""
        )

    def test_submit_posts_one_reply_with_a_machine_line_per_question(self, page):
        _stage_all(page)
        _form(page).locator(".question-form-submit").click()
        page.wait_for_function("window.__sent.length === 1", timeout=5000)

        sent = page.evaluate("window.__sent[0]")
        assert sent["content_type"] == "text/markdown"
        assert sent["reference_mid"] == FORM_MID
        assert sent["body"] == (
            "\u25b8 Deploy when? \u2014 Monday morning\n"
            "\u25b8 Who reviews? \u2014 Sean, Fritz\n"
            "\u25b8 Anything to add? \u2014 watch the queue\n"
            "answer:q-when:monday\n"
            "answer:q-who:sean,fritz\n"
            "answer:q-note:_free"
        )

    def test_double_tap_on_submit_posts_once(self, page):
        _stage_all(page)
        submit = _form(page).locator(".question-form-submit")
        submit.dispatch_event("click")
        submit.dispatch_event("click")
        page.wait_for_timeout(400)
        assert page.evaluate("window.__sent.length") == 1

    def test_submitted_form_reads_back_as_q_and_a(self, page):
        _stage_all(page)
        _form(page).locator(".question-form-submit").click()
        page.wait_for_function(f"roomMessages.some(m => m.mid === '{ANSWER_MID}')", timeout=5000)
        page.wait_for_timeout(200)

        # A submitted form is a transcript: each prompt with the answer given
        # for it, in payload order.
        form = _form(page)
        assert "answered" in (form.get_attribute("class") or "")
        assert "question-readback" in (form.get_attribute("class") or "")
        assert "question-wizard" not in (form.get_attribute("class") or "")
        assert form.locator(".question-title").inner_text() == "Ship checklist"

        lines = form.locator(".question-qa-line")
        assert lines.count() == 3
        assert [line.get_attribute("data-qid") for line in lines.all()] == [
            "q-when",
            "q-who",
            "q-note",
        ]
        assert form.locator(".question-qa-prompt").all_inner_texts() == [
            "Deploy when?",
            "Who reviews?",
            "Anything to add?",
        ]
        assert form.locator(".question-qa-answer").all_inner_texts() == [
            "Monday morning",
            "Sean, Fritz",
            "watch the queue",
        ]
        assert "Answered by You" in form.locator(".question-answered-by").inner_text()

        # Nothing about answering survives: no wizard, no items, no controls.
        assert form.locator(".question-item").count() == 0
        assert form.locator(".question-option").count() == 0
        assert form.locator(".question-wizard-nav").count() == 0
        assert form.locator(".question-form-submit").count() == 0
        assert form.locator(".question-form-progress").count() == 0
        assert form.locator(".question-free-text").count() == 0
        assert _controls_in_card(page, FORM_MID) == 0

    def test_a_skipped_optional_question_reads_as_skipped(self, page):
        """An unanswered optional question is a line in the transcript, not a
        hole in it."""
        _form(page).locator('.question-item[data-qid="q-when"] [data-option-id="monday"]').click()
        _next(page)
        _form(page).locator('.question-item[data-qid="q-who"] [data-option-id="sean"]').click()
        _next(page)
        _next(page)
        _form(page).locator(".question-form-submit").click()
        page.wait_for_function(f"roomMessages.some(m => m.mid === '{ANSWER_MID}')", timeout=5000)
        page.wait_for_timeout(200)

        skipped = _form(page).locator('.question-qa-line[data-qid="q-note"] .question-qa-answer')
        assert skipped.inner_text() == "Skipped"
        assert "missing" in (skipped.get_attribute("class") or "")

    def test_submit_clears_the_staged_state(self, page):
        _stage_all(page)
        _form(page).locator(".question-form-submit").click()
        page.wait_for_function(f"roomMessages.some(m => m.mid === '{ANSWER_MID}')", timeout=5000)
        assert (
            page.evaluate(
                f"Object.keys(localStorage).filter(k => k.startsWith('ddq:{FORM_MID}:')).length"
            )
            == 0
        )

    def test_another_members_form_answer_is_attributed(self, page):
        page.evaluate(
            """() => {
            roomMessages.push({
                mid: '0192a000-0000-7000-8000-0000000000dd', room_id: 'room-test',
                from_id: 'bob-id', content_type: 'text/markdown',
                reference_mid: '0192a000-0000-7000-8000-000000000004',
                body: '\\u25b8 Deploy when? \\u2014 Tonight\\nanswer:q-when:tonight',
                created_at: '2026-08-01T10:09:00Z'});
            renderRoomMessages({skipReadCursor: true});
        }"""
        )
        form = _form(page)
        assert (
            form.locator('.question-item[data-qid="q-when"] [data-option-id="tonight"]')
            .locator(".question-option-who")
            .inner_text()
            == "Bob"
        )
        assert "Answered by Bob" in form.locator(".question-answered-by").inner_text()
        # Bob's answer does not lock the form for me: my wizard is still live.
        assert "question-wizard" in (form.get_attribute("class") or "")
        assert form.locator(".question-wizard-nav").count() == 1

    def test_form_quote_uses_the_title(self, page):
        """A form's first readable line is its title, so that is what a reply
        pointing at the card quotes."""
        reply_mid = "0192a000-0000-7000-8000-0000000000ff"
        page.evaluate(
            """(replyMid) => {
            roomMessages.push({
                mid: replyMid, room_id: 'room-test',
                from_id: 'bob-id', content_type: 'text/markdown',
                reference_mid: '0192a000-0000-7000-8000-000000000004',
                body: 'filling this in now',
                created_at: '2026-08-01T10:10:00Z'});
            renderRoomMessages({skipReadCursor: true});
        }""",
            reply_mid,
        )
        quote = page.locator(f'.room-message[data-mid="{reply_mid}"] .reply-quote-body')
        assert "Ship checklist" in quote.inner_text()
        assert "{" not in quote.inner_text()


class TestSkip:
    """Every question can be skipped, `optional` or not, and a skip is posted
    as ``answer:<qid>:_skip`` so a watcher can tell it from silence."""

    def test_skip_on_a_single_card_posts_a_skip_line(self, page):
        _card(page, QUESTION_MID).locator(".question-skip").click()
        page.wait_for_function("window.__sent.length === 1", timeout=5000)
        sent = page.evaluate("window.__sent[0]")
        assert sent["reference_mid"] == QUESTION_MID
        assert sent["body"] == "\u25b8 Skipped\nanswer:q-deploy:_skip"

        page.wait_for_timeout(200)
        answer = _card(page, QUESTION_MID).locator(".question-qa-answer")
        assert answer.inner_text() == "Skipped"
        assert "missing" in (answer.get_attribute("class") or "")
        assert _controls_in_card(page, QUESTION_MID) == 0

    def test_skip_on_a_multi_card_drops_the_staged_selection(self, page):
        card = _card(page, MULTI_MID)
        card.locator('.question-option[data-option-id="sean"]').click()
        _card(page, MULTI_MID).locator(".question-skip").click()
        page.wait_for_function("window.__sent.length === 1", timeout=5000)
        assert page.evaluate("window.__sent[0].body") == "\u25b8 Skipped\nanswer:q-review:_skip"

    def test_another_members_skip_dims_nothing(self, page):
        page.evaluate("""() => {
            roomMessages.push({
                mid: '0192a000-0000-7000-8000-0000000000b1', room_id: 'room-test',
                from_id: 'bob-id', content_type: 'text/markdown',
                reference_mid: '0192a000-0000-7000-8000-000000000001',
                body: '\\u25b8 Skipped\\nanswer:q-deploy:_skip',
                created_at: '2026-08-01T10:05:00Z'});
            renderRoomMessages({skipReadCursor: true});
        }""")
        card = _card(page, QUESTION_MID)
        assert card.locator(".question-option.dimmed").count() == 0
        assert card.locator(".question-option.chosen").count() == 0
        # Still mine to answer, and Bob's skip reads back under the controls.
        assert card.locator(".question-skip").count() == 1
        assert card.locator(".question-qa-others .question-qa-answer").inner_text() == (
            "Bob: Skipped"
        )

    def test_the_skip_id_is_reserved(self, page):
        page.evaluate("""() => {
            roomMessages[0].body = JSON.stringify({
                qid: 'q-x', prompt: 'Reserved id',
                options: [{id: '_skip', label: 'Skip'}, {id: 'b', label: 'B'}],
            });
            renderRoomMessages({skipReadCursor: true});
        }""")
        assert _card(page, QUESTION_MID).count() == 0

    def test_every_form_question_has_a_skip_control(self, page):
        for qid in ("q-when", "q-who", "q-note"):
            skip = _form(page).locator(f'.question-item[data-qid="{qid}"] .question-skip')
            assert skip.count() == 1
            assert skip.get_attribute("aria-pressed") == "false"
            _next(page)

    def test_a_skip_settles_a_required_question(self, page):
        _form(page).locator(".question-skip").click()
        form = _form(page)
        skip = form.locator(".question-skip")
        assert skip.get_attribute("aria-pressed") == "true"
        assert skip.inner_text() == "Skipped"
        assert "unanswered" not in (form.locator(".question-item").get_attribute("class") or "")
        assert page.evaluate("window.__sent.length") == 0

    def test_skip_and_a_choice_replace_each_other(self, page):
        when = '.question-item[data-qid="q-when"]'
        _form(page).locator(f'{when} [data-option-id="monday"]').click()
        _form(page).locator(f"{when} .question-skip").click()
        form = _form(page)
        assert form.locator(f"{when} .question-option.staged").count() == 0
        assert form.locator(f"{when} .question-skip").get_attribute("aria-pressed") == "true"

        _form(page).locator(f'{when} [data-option-id="tonight"]').click()
        form = _form(page)
        assert form.locator(f"{when} .question-option.staged").count() == 1
        assert form.locator(f"{when} .question-skip").get_attribute("aria-pressed") == "false"

        # Skip toggles: a second tap un-skips, leaving the question open.
        _form(page).locator(f"{when} .question-skip").click()
        _form(page).locator(f"{when} .question-skip").click()
        form = _form(page)
        assert form.locator(f"{when} .question-skip").get_attribute("aria-pressed") == "false"
        assert "unanswered" in (form.locator(when).get_attribute("class") or "")

    def test_skip_and_typed_text_replace_each_other(self, page):
        _next(page)
        _next(page)
        inp = _form(page).locator(".question-free-input")
        inp.fill("watch the queue")
        _form(page).locator(".question-skip").click()
        assert _form(page).locator(".question-free-input").input_value() == ""

        inp = _form(page).locator(".question-free-input")
        inp.click()
        inp.type("never mind")
        # Typing un-skips in place, without rebuilding the input under the caret.
        assert page.evaluate("document.activeElement.className") == "question-free-input"
        assert _form(page).locator(".question-skip").get_attribute("aria-pressed") == "false"

    def test_skip_one_answer_one_then_submit(self, page):
        _form(page).locator('.question-item[data-qid="q-when"] .question-skip').click()
        _next(page)
        _form(page).locator('.question-item[data-qid="q-who"] [data-option-id="sean"]').click()
        _next(page)
        _next(page)

        form = _form(page)
        assert form.locator(".question-form-progress").inner_text() == (
            "Review \u00b7 1 of 3 chosen, 1 skipped"
        )
        review = form.locator('.question-review-line[data-qid="q-when"] .question-review-answer')
        assert review.inner_text() == "Skipped"
        submit = form.locator(".question-form-submit")
        assert submit.is_enabled()
        assert submit.inner_text() == "Submit \u00b7 1 skipped"

        submit.click()
        page.wait_for_function("window.__sent.length === 1", timeout=5000)
        # The untouched optional question contributes no line, as before.
        assert page.evaluate("window.__sent[0].body") == (
            "\u25b8 Deploy when? \u2014 Skipped\n"
            "\u25b8 Who reviews? \u2014 Sean\n"
            "answer:q-when:_skip\n"
            "answer:q-who:sean"
        )
        page.wait_for_timeout(200)
        assert _form(page).locator(".question-qa-answer").all_inner_texts() == [
            "Skipped",
            "Sean",
            "Skipped",
        ]

    def test_a_form_with_every_question_skipped_submits(self, page):
        for _ in range(3):
            _form(page).locator(".question-skip").click()
            _next(page)
        submit = _form(page).locator(".question-form-submit")
        assert submit.is_enabled()
        assert submit.inner_text() == "Submit \u00b7 3 skipped"
        submit.click()
        page.wait_for_function("window.__sent.length === 1", timeout=5000)
        assert page.evaluate("window.__sent[0].body") == (
            "\u25b8 Deploy when? \u2014 Skipped\n"
            "\u25b8 Who reviews? \u2014 Skipped\n"
            "\u25b8 Anything to add? \u2014 Skipped\n"
            "answer:q-when:_skip\n"
            "answer:q-who:_skip\n"
            "answer:q-note:_skip"
        )

    def test_a_staged_skip_survives_a_reload(self, page):
        _form(page).locator(".question-skip").click()
        page.reload()
        page.wait_for_load_state("networkidle")
        page.wait_for_function("typeof submitQuestionForm === 'function'", timeout=10000)
        page.evaluate(SETUP_ROOM_JS)
        assert _form(page).locator(".question-skip").get_attribute("aria-pressed") == "true"


def _seed(page, messages):
    """Replace the room's stream and re-render. Seeding the whole stream is
    what lets a case place an answer somewhere the client would not have put
    it: pages away from its question, or with a message in between."""
    page.evaluate(
        """(messages) => {
            roomMessages = messages;
            renderRoomMessages({skipReadCursor: true});
        }""",
        messages,
    )


def _question_msg(mid, payload, at="10:00:00"):
    return {
        "mid": mid,
        "room_id": "room-test",
        "from_id": "bob-id",
        "body": json.dumps(payload),
        "content_type": "application/x-question",
        "created_at": f"2026-08-01T{at}Z",
    }


def _answer_msg(mid, ref_mid, body, from_id="alice-id", at="10:01:00", attachments=None):
    msg = {
        "mid": mid,
        "room_id": "room-test",
        "from_id": from_id,
        "content_type": "text/markdown",
        "reference_mid": ref_mid,
        "body": body,
        "created_at": f"2026-08-01T{at}Z",
    }
    if attachments:
        msg["attachments"] = attachments
    return msg


def _plain_msg(mid, body="ping, did you see the checklist?", ref_mid=None, at="10:02:00"):
    msg = {
        "mid": mid,
        "room_id": "room-test",
        "from_id": "bob-id",
        "content_type": "text/markdown",
        "body": body,
        "created_at": f"2026-08-01T{at}Z",
    }
    if ref_mid:
        msg["reference_mid"] = ref_mid
    return msg


def _bubble(page, mid):
    return page.locator(f'.room-message[data-mid="{mid}"]')


class TestAnswerInPlace:
    """``answer:<qid>:<ids>`` is how a card gets its answer back, not a
    message. It renders no bubble anywhere in the stream — at any distance
    from its question, whoever sent it, whatever points at it — and the
    card's read-back is the only view of an answer."""

    def test_an_adjacent_answer_renders_no_bubble(self, page):
        form = page.evaluate("() => window.__form")
        _seed(
            page,
            [
                _question_msg(SEEDED_QUESTION_MID, form),
                _answer_msg(SEEDED_ANSWER_MID, SEEDED_QUESTION_MID, FORM_ANSWER_BODY),
            ],
        )

        card = _card(page, SEEDED_QUESTION_MID)
        assert "question-readback" in (card.get_attribute("class") or "")
        assert card.locator(".question-qa-answer").all_inner_texts() == [
            "Monday morning",
            "Sean, Fritz",
            "watch the queue",
        ]
        assert _bubble(page, SEEDED_ANSWER_MID).count() == 0
        assert "answer:q-when" not in page.locator("#room-message-list").inner_text()

    def test_an_intervening_message_does_not_bring_the_bubble_back(self, page):
        """Position is not a guard: the machine line is plumbing wherever it
        landed, and the message between them is untouched."""
        form = page.evaluate("() => window.__form")
        _seed(
            page,
            [
                _question_msg(SEEDED_QUESTION_MID, form),
                _plain_msg(SEEDED_CHATTER_MID),
                _answer_msg(
                    SEEDED_ANSWER_MID, SEEDED_QUESTION_MID, FORM_ANSWER_BODY, at="10:03:00"
                ),
            ],
        )

        assert _card(page, SEEDED_QUESTION_MID).locator(".question-qa-line").count() == 3
        assert _bubble(page, SEEDED_ANSWER_MID).count() == 0
        assert _bubble(page, SEEDED_CHATTER_MID).count() == 1
        assert "answer:q-when" not in page.locator("#room-message-list").inner_text()

    def test_a_distant_answer_renders_no_bubble(self, page):
        """Four messages of chatter later, it is still plumbing."""
        form = page.evaluate("() => window.__form")
        chatter = [
            _plain_msg(
                f"0192a000-0000-7000-8000-0000000001{n:02d}", body=f"chatter {n}", at="10:02:00"
            )
            for n in range(4)
        ]
        _seed(
            page,
            [_question_msg(SEEDED_QUESTION_MID, form)]
            + chatter
            + [
                _answer_msg(SEEDED_ANSWER_MID, SEEDED_QUESTION_MID, FORM_ANSWER_BODY, at="10:09:00")
            ],
        )

        assert _bubble(page, SEEDED_ANSWER_MID).count() == 0
        for msg in chatter:
            assert _bubble(page, msg["mid"]).count() == 1
        assert _card(page, SEEDED_QUESTION_MID).locator(".question-qa-line").count() == 3

    def test_two_answers_are_both_suppressed_and_both_named(self, page):
        form = page.evaluate("() => window.__form")
        _seed(
            page,
            [
                _question_msg(SEEDED_QUESTION_MID, form),
                _answer_msg(SEEDED_ANSWER_MID, SEEDED_QUESTION_MID, FORM_ANSWER_BODY),
                _answer_msg(
                    SEEDED_OTHER_MID,
                    SEEDED_QUESTION_MID,
                    "\u25b8 Deploy when? \u2014 Tonight\nanswer:q-when:tonight",
                    from_id="bob-id",
                    at="10:02:00",
                ),
            ],
        )

        card = _card(page, SEEDED_QUESTION_MID)
        assert card.locator(
            '.question-qa-line[data-qid="q-when"] .question-qa-answer'
        ).all_inner_texts() == ["You: Monday morning", "Bob: Tonight"]
        assert _bubble(page, SEEDED_ANSWER_MID).count() == 0
        assert _bubble(page, SEEDED_OTHER_MID).count() == 0
        assert "Answered by You, Bob" in card.locator(".question-answered-by").inner_text()

    def test_another_members_answer_has_no_bubble_and_reads_back_on_the_card(self, page):
        """The card is still mine to fill in, so it keeps its controls — and
        carries Bob's read-back below them, because his bubble is gone too."""
        form = page.evaluate("() => window.__form")
        _seed(
            page,
            [
                _question_msg(SEEDED_QUESTION_MID, form),
                _answer_msg(
                    SEEDED_OTHER_MID,
                    SEEDED_QUESTION_MID,
                    "\u25b8 Deploy when? \u2014 Tonight\nanswer:q-when:tonight",
                    from_id="bob-id",
                ),
            ],
        )

        card = _card(page, SEEDED_QUESTION_MID)
        assert "question-wizard" in (card.get_attribute("class") or "")
        assert card.locator(".question-wizard-nav").count() == 1
        assert _bubble(page, SEEDED_OTHER_MID).count() == 0

        others = card.locator(".question-qa-others")
        assert others.count() == 1
        assert (
            others.locator('.question-qa-line[data-qid="q-when"] .question-qa-answer').inner_text()
            == "Bob: Tonight"
        )
        assert "Answered by Bob" in card.locator(".question-answered-by").inner_text()
        assert "answer:q-when" not in page.locator("#room-message-list").inner_text()

    def test_another_members_free_text_reads_back_on_the_card(self, page):
        """The read-back is the only view of an answer, so it has to carry the
        part no option button can show: another member's typed text."""
        form = page.evaluate("() => window.__form")
        _seed(
            page,
            [
                _question_msg(SEEDED_QUESTION_MID, form),
                _answer_msg(
                    SEEDED_OTHER_MID,
                    SEEDED_QUESTION_MID,
                    "\u25b8 Anything to add? \u2014 watch the queue\nanswer:q-note:_free",
                    from_id="bob-id",
                ),
            ],
        )

        others = _card(page, SEEDED_QUESTION_MID).locator(".question-qa-others")
        assert (
            others.locator('.question-qa-line[data-qid="q-note"] .question-qa-answer').inner_text()
            == "Bob: watch the queue"
        )
        assert _bubble(page, SEEDED_OTHER_MID).count() == 0

    def test_a_reply_to_an_answer_keeps_its_bubble_and_loses_the_quote(self, page):
        """A quote of a message that is not rendered is left out, the same way
        a quote of a message outside the loaded window is."""
        form = page.evaluate("() => window.__form")
        _seed(
            page,
            [
                _question_msg(SEEDED_QUESTION_MID, form),
                _answer_msg(SEEDED_ANSWER_MID, SEEDED_QUESTION_MID, FORM_ANSWER_BODY),
                _plain_msg(
                    SEEDED_CHATTER_MID,
                    body="Monday works",
                    ref_mid=SEEDED_ANSWER_MID,
                    at="10:04:00",
                ),
            ],
        )

        assert _bubble(page, SEEDED_ANSWER_MID).count() == 0
        reply = _bubble(page, SEEDED_CHATTER_MID)
        assert reply.count() == 1
        assert "Monday works" in reply.inner_text()
        assert reply.locator(".reply-quote").count() == 0

    def test_a_reaction_to_an_answer_does_not_resurrect_it(self, page):
        """A reaction is drawn on the element it points at, so a reaction to an
        answer has nowhere to land. Reacting to plumbing leaves no trace."""
        form = page.evaluate("() => window.__form")
        _seed(
            page,
            [
                _question_msg(SEEDED_QUESTION_MID, form),
                _answer_msg(SEEDED_ANSWER_MID, SEEDED_QUESTION_MID, FORM_ANSWER_BODY),
                {
                    "mid": SEEDED_CHATTER_MID,
                    "room_id": "room-test",
                    "from_id": "bob-id",
                    "content_type": "reaction",
                    "reference_mid": SEEDED_ANSWER_MID,
                    "body": "\U0001f44d",
                    "created_at": "2026-08-01T10:05:00Z",
                },
            ],
        )

        assert _bubble(page, SEEDED_ANSWER_MID).count() == 0
        assert _bubble(page, SEEDED_CHATTER_MID).count() == 0
        # The badge hung on the answer's element, so it goes with it.
        assert "\U0001f44d" not in page.locator("#room-message-list").inner_text()

    def test_an_answer_with_an_attachment_keeps_the_file_not_the_text(self, page):
        """The card reads back answers and not files, so the element survives
        for the attachment alone: chip yes, machine line no."""
        form = page.evaluate("() => window.__form")
        _seed(
            page,
            [
                _question_msg(SEEDED_QUESTION_MID, form),
                _answer_msg(
                    SEEDED_ANSWER_MID,
                    SEEDED_QUESTION_MID,
                    FORM_ANSWER_BODY,
                    attachments=[
                        {
                            "id": "att-1",
                            "filename": "queue.log",
                            "content_type": "text/plain",
                            "size": 2048,
                        }
                    ],
                ),
            ],
        )

        bubble = _bubble(page, SEEDED_ANSWER_MID)
        assert bubble.count() == 1
        assert bubble.locator(".file-attachment").inner_text().startswith("\U0001f4c4 queue.log")
        assert bubble.locator(".message-body").inner_text() == ""
        assert "answer:q-when" not in page.locator("#room-message-list").inner_text()
        # The card still reads the answer back; the file is the only extra.
        assert _card(page, SEEDED_QUESTION_MID).locator(".question-qa-line").count() == 3

    def test_a_reply_that_is_not_an_answer_keeps_its_bubble(self, page):
        """Identification runs through the answer map, so a machine line whose
        qid belongs to no question on the card is prose."""
        form = page.evaluate("() => window.__form")
        _seed(
            page,
            [
                _question_msg(SEEDED_QUESTION_MID, form),
                _answer_msg(
                    SEEDED_OTHER_MID,
                    SEEDED_QUESTION_MID,
                    "answer:q-not-on-this-card:monday",
                    from_id="bob-id",
                ),
            ],
        )

        assert _bubble(page, SEEDED_OTHER_MID).count() == 1
        assert "answer:q-not-on-this-card" in _bubble(page, SEEDED_OTHER_MID).inner_text()
        assert _card(page, SEEDED_QUESTION_MID).locator(".question-qa-others").count() == 0

    def test_a_single_question_answer_renders_no_bubble(self, page):
        """The same rule one level down, where the card is one prompt."""
        question = page.evaluate("() => window.__question")
        _seed(
            page,
            [
                _question_msg(SEEDED_QUESTION_MID, question),
                _answer_msg(
                    SEEDED_ANSWER_MID,
                    SEEDED_QUESTION_MID,
                    "\u25b8 Monday morning\nanswer:q-deploy:monday",
                ),
            ],
        )

        card = _card(page, SEEDED_QUESTION_MID)
        assert card.locator(".question-qa-prompt").inner_text() == "Deploy tonight or Monday?"
        assert card.locator(".question-qa-answer").inner_text() == "Monday morning"
        assert _bubble(page, SEEDED_ANSWER_MID).count() == 0

    def test_a_read_back_has_nothing_to_tap_on_a_phone(self, page):
        """The 44px floor is measured on controls; a read-back's answer is
        that there are none, portrait and landscape."""
        assert page.viewport_size == {"width": 390, "height": 844}
        form = page.evaluate("() => window.__form")
        _seed(
            page,
            [
                _question_msg(SEEDED_QUESTION_MID, form),
                _answer_msg(SEEDED_ANSWER_MID, SEEDED_QUESTION_MID, FORM_ANSWER_BODY),
            ],
        )

        assert _controls_in_card(page, SEEDED_QUESTION_MID) == 0
        assert _tap_targets_under_44px(page, SEEDED_QUESTION_MID) == []

        page.set_viewport_size({"width": 844, "height": 390})
        page.wait_for_timeout(100)
        assert _tap_targets_under_44px(page, SEEDED_QUESTION_MID) == []


# The twin-room message that prompted fence support: prose, then a
# notes-style fence in deaddrop_ask's loose input shape.
FENCE_PAYLOAD = {
    "title": "Replicant restart",
    "questions": [
        {
            "qid": "replicant-restart",
            "question": "What should I do?",
            "options": [
                "Resume same game (recommended)",
                "Fresh game: wipe account + new code",
                "Leave it ended",
            ],
            "allow_free_text": True,
        }
    ],
}
FENCE_BODY = (
    "The box is running but the game ended itself.\n\n"
    f"```question\n{json.dumps(FENCE_PAYLOAD)}\n```"
)


class TestQuestionFence:
    """A ```question fence in a markdown message is the same card
    deaddrop_ask posts, keyed by the message's own mid."""

    def test_parser_normalizes_the_loose_shape_and_strips_the_fence(self, page):
        parsed = page.evaluate("(body) => parseQuestionFence(body)", FENCE_BODY)
        assert parsed["text"] == "The box is running but the game ended itself."
        # One question is a single card, as deaddrop_ask posts it.
        assert parsed["payload"]["isForm"] is False
        assert parsed["payload"]["title"] == "Replicant restart"
        (q,) = parsed["payload"]["questions"]
        assert q["qid"] == "replicant-restart"
        assert q["prompt"] == "What should I do?"
        assert q["allow_free_text"] is True
        # Ids minted the way deaddrop_ask's _slug mints them.
        assert [o["id"] for o in q["options"]] == [
            "resume-same-game-recommended",
            "fresh-game-wipe-account-new-code",
            "leave-it-ended",
        ]

    def test_parser_mints_qids_and_keeps_a_form_a_form(self, page):
        body = (
            "```question\n"
            + json.dumps(
                {
                    "questions": [
                        {"question": "Ship it?", "options": ["Yes", "No"]},
                        {"qid": "who", "prompt": "Who?", "options": [{"id": "me", "label": "Me"}]},
                    ]
                }
            )
            + "\n```"
        )
        payload = page.evaluate("(body) => parseQuestionFence(body).payload", body)
        assert payload["isForm"] is True
        assert [q["qid"] for q in payload["questions"]] == ["ship-it", "who"]

    @pytest.mark.parametrize(
        "body",
        [
            "no fence here",
            "```question\n{not json\n```",
            '```question\n{"question": "No options", "options": []}\n```',
            '```json\n{"question": "Q", "options": ["a", "b"]}\n```',
        ],
    )
    def test_parser_rejects_what_is_not_a_card(self, page, body):
        assert page.evaluate("(body) => parseQuestionFence(body)", body) is None

    def test_fence_renders_as_text_plus_card(self, page):
        _seed(page, [_plain_msg(SEEDED_QUESTION_MID, body=FENCE_BODY)])
        bubble = _bubble(page, SEEDED_QUESTION_MID)
        assert bubble.locator("pre").count() == 0
        assert "The box is running" in bubble.locator(".message-body > p").inner_text()
        card = _card(page, SEEDED_QUESTION_MID)
        assert card.get_attribute("data-qid") == "replicant-restart"
        assert card.locator(".question-option").count() == 3

    def test_tap_answers_the_fence_message(self, page):
        _seed(page, [_plain_msg(SEEDED_QUESTION_MID, body=FENCE_BODY)])
        _card(page, SEEDED_QUESTION_MID).locator(
            '.question-option[data-option-id="leave-it-ended"]'
        ).click()
        page.wait_for_function("window.__sent.length === 1", timeout=5000)
        sent = page.evaluate("window.__sent[0]")
        assert sent["reference_mid"] == SEEDED_QUESTION_MID
        assert sent["body"] == "\u25b8 Leave it ended\nanswer:replicant-restart:leave-it-ended"

        # The answer reads back on the card and has no bubble; the text stays.
        page.wait_for_function(f"roomMessages.some(m => m.mid === '{ANSWER_MID}')", timeout=5000)
        page.wait_for_timeout(200)
        card = _card(page, SEEDED_QUESTION_MID)
        assert "question-readback" in (card.get_attribute("class") or "")
        assert card.locator(".question-qa-answer").inner_text() == "Leave it ended"
        assert _bubble(page, ANSWER_MID).count() == 0
        assert "The box is running" in _bubble(page, SEEDED_QUESTION_MID).inner_text()

    def test_fence_beside_an_ask_card_yields_only_the_card(self, page):
        ask = {
            "qid": "replicant-restart-what-should-i-do",
            "prompt": "Replicant restart: what should I do?",
            "options": [{"id": "resume", "label": "Resume"}, {"id": "leave", "label": "Leave"}],
            "title": "Replicant restart",
        }
        _seed(
            page,
            [
                _plain_msg(SEEDED_QUESTION_MID, body=FENCE_BODY, at="10:00:00"),
                _question_msg(SEEDED_OTHER_MID, ask, at="10:00:07"),
            ],
        )
        fence_bubble = _bubble(page, SEEDED_QUESTION_MID)
        assert fence_bubble.locator(".question-card").count() == 0
        assert fence_bubble.locator("pre").count() == 0
        assert "The box is running" in fence_bubble.inner_text()
        assert page.locator("#room-message-list .question-card").count() == 1
        assert _card(page, SEEDED_OTHER_MID).count() == 1

    def test_another_senders_card_does_not_shadow_a_fence(self, page):
        ask = {"qid": "q", "prompt": "Unrelated?", "options": [{"id": "y", "label": "Y"}]}
        other = _question_msg(SEEDED_OTHER_MID, ask, at="10:00:07")
        other["from_id"] = "alice-id"
        _seed(page, [_plain_msg(SEEDED_QUESTION_MID, body=FENCE_BODY), other])
        assert _card(page, SEEDED_QUESTION_MID).count() == 1
