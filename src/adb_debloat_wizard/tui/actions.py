"""Default-cancel confirmations and read-only review of device operation results."""

import asyncio

from rich.text import Text
from textual import events, work
from textual.app import ComposeResult
from textual.containers import Horizontal, VerticalScroll
from textual.screen import Screen
from textual.widgets import Button, SelectionList, Static

from adb_debloat_wizard.adb import APPOPS_RESTRICT_OPS, HARDENING_OPTIONS, DeviceTargetError
from adb_debloat_wizard.device_changes import Changes, ChangeSession, ScopeChanged, Step, Stopped
from adb_debloat_wizard.i18n import t
from adb_debloat_wizard.presentation import rollback_message
from adb_debloat_wizard.tui.recovery import RollbackScreen


def _describe(changes: Changes) -> str:
    lines = []
    if changes.source:
        lines.append(str(changes.source.directory))
    for item in changes.disable:
        lines.append(f"{t('review.disable')}  [{item.profile}]  {item.package}")
    if changes.restrict:
        lines.append(rollback_message("restrict.panel"))
        lines.append(", ".join(APPOPS_RESTRICT_OPS) + " → ignore · standby → restricted")
    for package in changes.restrict:
        lines.append(f"{t('review.restrict')}  [{package.profile}]  {package.package}")
    for option in changes.settings:
        lines.append(t(option.label_key))
        lines.extend(f"  {ns}.{key} → {value}" for ns, key, value in option.settings)
    return "\n".join(lines)


def _outcomes(session: ChangeSession) -> str:
    labels = {
        "disabled": t("changes.done"),
        "restricted": t("changes.done"),
        "set": t("changes.done"),
        "uninstalled": t("changes.removed"),
        "failed": t("changes.failed"),
        "uncertain": t("changes.uncertain"),
        "skipped_unknown": t("changes.unknown"),
        "irreversible": t("changes.unsupported"),
    }
    return "\n".join(
        f"{name}  ·  {labels.get(status, t('review.skipped'))}" for name, status in session.results
    )


class Confirmation(Screen[bool]):
    def __init__(self, changes: Changes) -> None:
        super().__init__()
        self.session = ChangeSession(changes)
        self.running = False
        self.attempted = False
        self.quit_requested = False
        self.step: Step | None = "apply"
        self.body = Static(_describe(changes), markup=False)
        self.status = Static(
            t("changes.confirm", serial=changes.serial), id="progress", markup=False
        )
        self.cancel = Button(t("audit.cancel"), id="cancel")
        self.submit = Button(t("changes.apply"), id="apply", variant="error")
        self.buttons: dict[Step, Button] = {
            "apply": self.submit,
            "fallback": Button(t("changes.uninstall"), id="fallback", variant="error"),
            "reboot": Button(t("changes.reboot"), id="reboot", variant="error"),
        }
        self.journal = Static(markup=False, id="journal")

    def compose(self) -> ComposeResult:
        yield Static(
            f"{t('live.target')}  ·  {self.session.changes.serial}", markup=False, classes="heading"
        )
        with VerticalScroll(id="review"):
            yield self.body
        yield self.journal
        yield self.status
        with Horizontal(id="controls"):
            yield self.cancel
            for button in self.buttons.values():
                button.display = button is self.submit
                yield button
        self.call_later(self.cancel.focus)

    def back(self) -> None:
        if self.running:
            self.stop()
        else:
            self.dismiss(self.attempted)

    def stop(self, *, quit_app: bool = False) -> None:
        self.quit_requested |= quit_app
        self.session.journal.stop_requested.set()
        self.status.update(t("changes.stopping"))
        self.cancel.disabled = True

    def on_key(self, event: events.Key) -> None:  # unref: ignore[unused-method]
        if event.key == "escape":
            event.stop()
            self.back()
        elif event.key == "b" and not self.running and self.session.path:
            event.stop()
            self.step = None
            self.submit.display = False
            self.status.update(t("changes.review_again"))
            self.app.push_screen(RollbackScreen(self.session.path))

    def on_button_pressed(self, event: Button.Pressed) -> None:  # unref: ignore[unused-method]
        if not self.is_current:
            return
        if event.button is self.cancel:
            self.back()
        elif event.button is self.submit and not self.running and self.step:
            step, self.step = self.step, None
            self.running = True
            self.attempted = True
            self.submit.disabled = True
            self.cancel.label = t("changes.stop")
            self.cancel.focus()
            self.status.update(t("changes.running", serial=self.session.changes.serial))
            self.execute(step)

    @work
    async def execute(self, step: Step) -> None:
        try:
            await asyncio.to_thread(self.session.run, step)
        except Stopped:
            message = t("changes.stopped")
        except (ScopeChanged, DeviceTargetError):
            message = t("changes.blocked")
        except Exception:
            # A journal may contain a pending write. Do not retry or expose worker locals.
            message = t("changes.interrupted")
        else:
            message = t("step6.reboot_sent") if step == "reboot" else t("changes.finished")
            if not self.session.journal.stop_requested.is_set():
                self.step = self.session.next_step
        self.finish(message)
        if self.quit_requested:
            self.app.exit()

    def finish(self, message: str) -> None:
        self.running = False
        self.cancel.disabled = False
        self.cancel.label = t("audit.cancel") if self.step else t("tui.back")
        self.cancel.focus()
        self.submit.display = False
        if self.step:
            self.submit = self.buttons[self.step]
            self.submit.display = True
        if self.session.path:
            self.journal.update(f"B  {t('restore.title')}  ·  {self.session.path}")
        body = _outcomes(self.session)
        if self.step == "fallback":
            message = t("step6.confirm_uninstall_fallback", count=len(self.session.fallback))
            body = (
                "\n".join(f"[{item.profile}] {item.package}" for item, _ in self.session.fallback)
                + "\n\n"
                + body
            )
        elif self.step == "reboot":
            message = t("step6.confirm_reboot")
        self.submit.disabled = not self.step
        self.body.update(body)
        self.query_one("#review", VerticalScroll).scroll_home(animate=False)
        self.status.update(message)


class Hardening(Screen[None]):
    def __init__(self, serial: str) -> None:
        super().__init__()
        self.serial = serial
        self.options = SelectionList[int](
            *[(Text(t(option.label_key)), i, False) for i, option in enumerate(HARDENING_OPTIONS)]
        )

    def compose(self) -> ComposeResult:
        yield Static(f"{t('live.target')}  ·  {self.serial}", markup=False, classes="heading")
        yield Static(rollback_message("harden.panel"), markup=False)
        yield self.options
        yield Static(
            f"Esc {t('tui.back')}   {t('review.space')} {t('review.toggle')}   C {t('changes.review')}",
            classes="keys",
        )

    def on_key(self, event: events.Key) -> None:  # unref: ignore[unused-method]
        if event.key == "escape":
            event.stop()
            self.dismiss()
        elif event.key == "c" and self.options.selected:
            event.stop()
            settings = tuple(HARDENING_OPTIONS[i] for i in self.options.selected)
            self.app.push_screen(
                Confirmation(Changes(self.serial, settings=settings)), self.returned
            )

    def returned(self, attempted: bool | None) -> None:
        if attempted:
            self.dismiss()
