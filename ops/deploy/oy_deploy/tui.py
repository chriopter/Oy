"""The Textual TUI: phases, sync and media progress, the media countdown, and every node's reachability."""

from __future__ import annotations

from textual import work
from textual.app import App, ComposeResult
from textual.containers import Horizontal, Vertical
from textual.screen import Screen
from textual.widgets import Button, DataTable, Footer, Header, Input, Label, ProgressBar, RichLog, Static

from . import cli, config, run, steps

MARK = {"wait": "  ", "run": "> ", "ok": "ok", "fail": "!!"}


class Observer:
    """run.Runner's observer, from the worker thread into the app."""

    def __init__(self, app: "Board"):
        self.app = app

    def step(self, step, state):
        self.app.call_from_thread(self.app.on_step, step, state)

    def log(self, text):
        self.app.call_from_thread(self.app.query_one("#log", RichLog).write, text)

    def progress(self, kind, done, total):
        self.app.call_from_thread(self.app.on_progress, kind, done, total)

    def countdown(self, seconds):
        self.app.call_from_thread(self.app.on_countdown, seconds)


class Board(App):
    CSS = """
    #top { height: 1fr; }
    #left { width: 44; padding: 0 1; }
    #nodes { width: 1fr; }
    #log { height: 12; border-top: solid $accent; }
    ProgressBar { margin-bottom: 1; }
    """
    BINDINGS = [("q", "quit", "Quit")]

    def __init__(self, s: config.Settings, title: str):
        super().__init__()
        self.s, self.title = s, f"oy-deploy: {title}"
        self.nodes = list(s.nodes)
        self.plan: list[steps.Step] = []
        self.secrets: dict[str, str] = {}
        self.state: dict[str, str] = {}

    def compose(self) -> ComposeResult:
        yield Header()
        with Horizontal(id="top"):
            with Vertical(id="left"):
                yield Static(id="phases")
                yield Label("sync")
                yield ProgressBar(id="sync", show_eta=False)
                yield Label("", id="countdown")
                yield Label("media")
                yield ProgressBar(id="media", show_eta=False)
            yield DataTable(id="nodes", cursor_type="none")
        yield RichLog(id="log", wrap=True)
        yield Footer()

    def on_mount(self) -> None:
        self.query_one("#nodes", DataTable).add_columns("node", "zone", "ping", "reach", "health", "role", "lag",
                                                        "sync", "oy", "rotation")
        self.set_interval(5, self.probe)
        self.probe()
        if self.plan:
            self.start()

    @work(thread=True, exclusive=True, group="probe")
    def probe(self) -> None:
        unit = self.s.ingress.unit if self.s.ingress else ""
        rows = [run.row(n, unit if n.ingress else "") for n in self.nodes]
        self.call_from_thread(self.show_rows, rows)

    def show_rows(self, rows: list[dict]) -> None:
        t = self.query_one("#nodes", DataTable)
        t.clear()
        for r in rows:
            t.add_row(r["id"], r["zone"], f"{r['ping']:.1f} ms" if r["ping"] is not None else "-",
                      "yes" if r["reachable"] else "NO", "ok" if r["healthy"] else "down", str(r["role"]),
                      str(r["lag"]), r["sync"], r["version"] or "?", r["rotation"] or "-")

    def start(self) -> None:
        self.state = dict.fromkeys((st.phase for st in self.plan), "wait")
        self.show_phases()
        self.execute()

    @work(thread=True, exclusive=True, group="plan")
    def execute(self) -> None:
        try:
            run.Runner(self.secrets, observer=Observer(self), voters=self.s.voters).run(self.plan)
            self.call_from_thread(self.finished, "done. q to quit")
        except run.Failed as e:
            self.call_from_thread(self.finished, f"failed: {e}. Fix it and run again (every step is idempotent).")

    def finished(self, text: str) -> None:
        self.query_one("#log", RichLog).write(text)

    def on_step(self, step: steps.Step, state: str) -> None:
        if state == "run":
            self.query_one("#log", RichLog).write(f"{step.phase}: {step.title} ({step.node.id})")
        if state != "ok" or step is self.last(step.phase):
            self.state[step.phase] = state
        self.show_phases()

    def last(self, phase: str) -> steps.Step:
        return [st for st in self.plan if st.phase == phase][-1]

    def show_phases(self) -> None:
        self.query_one("#phases", Static).update("\n".join(f"{MARK[v]} {k}" for k, v in self.state.items()))

    def on_progress(self, kind: str, done: int, total: int) -> None:
        self.query_one(f"#{kind}", ProgressBar).update(total=max(total, 1), progress=done)
        if kind == "media":
            self.query_one("#countdown", Label).update("")

    def on_countdown(self, seconds: int) -> None:
        self.query_one("#countdown", Label).update(f"media distribution in {seconds} s")


class RunApp(Board):
    def __init__(self, s: config.Settings, plan: list[steps.Step], title: str):
        super().__init__(s, title)
        self.plan = plan


class Form(Screen):
    """The new server: SSH logins, id, zone, the Tailscale auth key and the operator key (in memory only)."""

    def __init__(self, s: config.Settings, a, key: str | None, operator: str | None = None):
        super().__init__()
        self.s, self.a, self.key, self.operator = s, a, key, operator

    def compose(self) -> ComposeResult:
        ids = ", ".join(n.id for n in self.s.nodes) or "none in the config"
        yield Header()
        with Vertical():
            yield Label(f"Existing node (id or SSH login; known: {ids})")
            yield Input(self.a.source or "", id="source")
            yield Label("New server: SSH login (key-based), e.g. root@192.0.2.10")
            yield Input(self.a.ssh or "", id="ssh")
            yield Label("New node id (hub-0 to hub-1023; another name: its [[node]] with number) and zone")
            yield Input(self.a.id or "", id="id")
            yield Input(self.a.zone or "", id="zone")
            if not self.key and self.s.tailscale:
                yield Label("Tailscale auth key (kept in memory, never written)")
                yield Input(password=True, id="key")
            if not self.operator:
                yield Label("Operator key, from the password manager (signs the join here; never written or sent)")
                yield Input(password=True, id="operator")
            yield Label("", id="error")
            yield Button("Start", variant="primary", id="start")

    def on_button_pressed(self) -> None:
        v = {i.id: i.value.strip() for i in self.query(Input)}
        try:
            src = self.s.node(v["source"])
            n = cli.new_node(self.s, v["ssh"], v["id"], v["zone"])
        except SystemExit as e:
            self.query_one("#error", Label).update(str(e))
            return
        if self.s.tailscale and not (self.key or v.get("key")):
            self.query_one("#error", Label).update("the Tailscale auth key is missing")
            return
        if not (self.operator or v.get("operator")):
            self.query_one("#error", Label).update("the operator key is missing")
            return
        self.dismiss((src, n, self.key or v.get("key", ""), self.operator or v["operator"]))


class AddApp(Board):
    def __init__(self, s: config.Settings, a, binary: str):
        super().__init__(s, "add")
        self.a, self.binary = a, binary

    def on_mount(self) -> None:
        super().on_mount()
        self.push_screen(Form(self.s, self.a, cli.auth_key(), cli.operator_key(self.s)), self.begin)

    def begin(self, result) -> None:
        src, n, key, operator = result
        self.secrets["tailscale-auth-key"] = key
        self.secrets["operator-key"] = operator
        if n not in self.nodes:
            self.nodes.append(n)
        from . import addnode
        addnode.free_number(self.s, src, n, lambda line: None)  # refuses as `add NAME` does
        self.plan = steps.add_plan(self.s, src, n, self.binary)
        self.start()
