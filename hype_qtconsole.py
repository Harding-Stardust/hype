r"""
IDA Pro 9.4+ plugin that opens a dockable Qt widget hosting a rich Jupyter qtconsole,
connected to the Jupyter kernel that HYPE (hype.py) runs in this IDA process.

This does NOT start a kernel. It only opens a *client* view onto the kernel, the same as `jupyter console --existing <file>` does.
It never connects to a kernel in another IDA, since your commands would then change the wrong IDB.

input(), %debug and pdb do not work in this console: they wait on IDA's main thread, that this window also needs to show the prompt.
Use an external client (jupyter console --existing <file>) for those.

Requires (in IDA's bundled Python / site-packages):
pip install --upgrade qtconsole jupyter_client

Usage:
Edit > Plugins > HYPE Qt Console (default hotkey: Ctrl-Alt-J)
"""

from __future__ import annotations

__version__ = "2026-12-22 22:13:03"
__author__ = "Harding"
__description__ = __doc__
__copyright__ = "Copyright 2026"
__credits__ = ["https://github.com/eset/ipyida"]
__license__ = "GPL 3.0"
__maintainer__ = "Harding"
__email__ = "not.at.the.moment@example.com"
__status__ = "Development"
__url__ = "https://github.com/Harding-Stardust/hype"

import os as _os
import sys as _sys
import threading as _threading
from typing import Any, Optional

try:
    import community_base  # https://github.com/Harding-Stardust/community_base
except Exception:
    print(f"{__file__}: Failed to import community_base. You need to install it from https://github.com/Harding-Stardust/community_base")
    raise

# Headless (idalib/ida_domain or idat) Qt can not be imported: IDA's PySide6 raises ImportError ("can only be used from the GUI version of IDA")
# and IDA's PyQt5 shim, that qtpy/qtconsole use, raises NotImplementedError. So no Qt imports at all then, init() skips the plugin
_G_IDA_HAS_GUI: bool = community_base.ida_is_in_gui_mode()
if _G_IDA_HAS_GUI:
    from PySide6 import QtWidgets # type: ignore[import-untyped]

try:
    if not _G_IDA_HAS_GUI: raise ImportError("No GUI (idalib/ida_domain or idat), Qt can not be used")
    import qtconsole.styles # type: ignore[import-untyped]
    from qtconsole.client import QtKernelClient # type: ignore[import-untyped]
    from qtconsole.manager import QtKernelManager # type: ignore[import-untyped]
    from qtconsole.rich_jupyter_widget import RichJupyterWidget # type: ignore[import-untyped]
    _G_QTCONSOLE_IMPORT_ERROR: Optional[BaseException] = None
except ImportError as arg_import_error:  # pragma: no cover - environment dependent
    qtconsole = None  # type: ignore[assignment]
    QtKernelClient = None  # type: ignore[assignment,misc]
    QtKernelManager = None  # type: ignore[assignment,misc]
    RichJupyterWidget = None  # type: ignore[assignment,misc]
    _G_QTCONSOLE_IMPORT_ERROR = arg_import_error


# --------------------------------------------------------------------------
# Configuration
# --------------------------------------------------------------------------
_G_USE_DARK_STYLE: bool = True # Set to False to use qtconsole's default light theme instead.

def _own_kernel_app() -> Any:
    """
    The kernel that hype.py runs in this IDA process.

    Asks ipykernel in this process and does not look for connection files: the default file can belong to another IDA.
    Raises RuntimeError, with a text for the user, if there is no running kernel.
    """
    l_module: Any = _sys.modules.get("ipykernel.kernelapp") # hype.py imports it, so no kernel is running if it is missing
    l_app: Any = l_module.IPKernelApp.instance() if l_module is not None and l_module.IPKernelApp.initialized() else None
    l_state: Optional[str] = getattr(l_app, "_hype_state", None) # Set by hype.py
    if l_state == "running":
        return l_app
    if any(l_thread.name == "ida-jupyter-kernel" for l_thread in _threading.enumerate()): # Also true before the IPKernelApp is created
        raise RuntimeError("The kernel is still starting, try again in a few seconds")
    raise RuntimeError("HYPE has no running kernel in this IDA. Start it with Edit --> Plugins --> HYPE (hype.py must be installed) and then open this console again")

# --------------------------------------------------------------------------
# Console widget
# --------------------------------------------------------------------------

class JupyterConsoleForm(community_base._ida_kernwin.PluginForm):
    """Dockable IDA form hosting a RichJupyterWidget connected to the kernel in this IDA process."""

    def __init__(self) -> None:
        super().__init__()
        self.connection_file_path: str = "" # Set in _connect_kernel()
        self.kernel_app: Any = None # The IPKernelApp we are connected to, a restarted kernel is a new one
        self.kernel_manager: Optional[QtKernelManager] = None
        self.kernel_client: Optional[QtKernelClient] = None
        self.jupyter_widget: Optional[RichJupyterWidget] = None
        self.parent_widget: Any = None # None == the form is not open

    def OnCreate(self, arg_form: community_base._ida_kernwin.TWidget) -> None:
        """Called by IDA once the underlying TWidget has been created."""
        community_base.log_print("Creating Jupyter console form", arg_type="DEBUG")
        self.parent_widget = self.FormToPyQtWidget(arg_form)
        self._build_ui()

    def _build_ui(self) -> None:
        """Build the layout and attempt to connect to the kernel. Can be called again to replace what is shown."""
        l_layout: Any = self.parent_widget.layout()
        if l_layout is None:
            l_layout = QtWidgets.QVBoxLayout()
            l_layout.setContentsMargins(0, 0, 0, 0)
            self.parent_widget.setLayout(l_layout)
        while l_layout.count(): # The old console or error text
            l_layout.takeAt(0).widget().deleteLater()

        if RichJupyterWidget is None:
            l_message: str = f"qtconsole is not installed in IDA's Python environment. Import error: {_G_QTCONSOLE_IMPORT_ERROR} Install it with: pip install --upgrade qtconsole jupyter_client"
            community_base.log_print(l_message, arg_type="ERROR")
            l_label: QtWidgets.QLabel = QtWidgets.QLabel(l_message)
            l_label.setWordWrap(True); l_layout.addWidget(l_label)
            return

        try:
            self._connect_kernel()
        except Exception as arg_connect_error:  # noqa: BLE001 - surfaced to user
            community_base.log_print(f"Failed to connect to kernel: {arg_connect_error}", arg_type="ERROR")
            l_error_label: QtWidgets.QLabel = QtWidgets.QLabel(f"Failed to connect to the kernel: {arg_connect_error}"); l_error_label.setWordWrap(True); l_layout.addWidget(l_error_label)
            return

        self.jupyter_widget = RichJupyterWidget()
        if _G_USE_DARK_STYLE:
            self._apply_dark_style(self.jupyter_widget)
        self.jupyter_widget.kernel_manager = self.kernel_manager
        self.jupyter_widget.kernel_client = self.kernel_client
        self.jupyter_widget.custom_interrupt = True # We did not start the kernel, so the kernel manager raises RuntimeError on Ctrl+C
        self.jupyter_widget.custom_interrupt_requested.connect(self._on_interrupt_requested)
        l_layout.addWidget(self.jupyter_widget)
        community_base.log_print(f"Loaded HYPE Qt Console version: {__version__} by {__author__}. This version was released {community_base._time_since(__version__)}", arg_type="INFO")

    @staticmethod
    def _on_interrupt_requested() -> None:
        """Ctrl+C in the console while a cell is running."""
        community_base.log_print('The kernel can not be interrupted from here. Copy "abort.ida" to the clipboard to stop a script that uses community_base', arg_type="WARNING")

    def reconnect_if_needed(self) -> None:
        """Try again if the last attempt failed, and connect to the new kernel if it has been restarted."""
        if self.jupyter_widget is not None:
            try:
                if _own_kernel_app() is self.kernel_app:
                    return
            except RuntimeError as arg_kernel_error:
                community_base.log_print(f"{arg_kernel_error}", arg_type="WARNING")
                return # Keep the old console, the user may want to read it
        self._disconnect()
        self._build_ui()

    @staticmethod
    def _apply_dark_style(arg_widget: RichJupyterWidget) -> None:
        """Apply qtconsole's built-in dark theme to a RichJupyterWidget.

        Equivalent to the old IPyIDA pattern of setting `style_sheet=qtconsole.styles.default_dark_style_sheet` and `syntax_style=qtconsole.styles.default_dark_syntax_style`,
        just applied directly rather than via ipyida.ida_qtconsole's set_widget_options() helper (which no longer applies here since we build the widget ourselves).
        """
        arg_widget.style_sheet = qtconsole.styles.default_dark_style_sheet
        arg_widget.syntax_style = qtconsole.styles.default_dark_syntax_style
        arg_widget.set_default_style(colors="linux")

    def _connect_kernel(self) -> None:
        """Load the connection file and start client channels.

        The kernel is looked up on every call (rather than once at plugin
        load time), so we get the one that is running right now.

        Raises:
            RuntimeError: if there is no running kernel in this IDA.
            FileNotFoundError: if the connection file does not exist.
            Exception: any error raised by qtconsole/jupyter_client while
                loading the connection file or starting channels.
        """
        l_kernel_app: Any = _own_kernel_app()
        self.connection_file_path = str(l_kernel_app.abs_connection_file)

        if not _os.path.isfile(self.connection_file_path):
            raise FileNotFoundError(f"Connection file not found: {self.connection_file_path}")

        community_base.log_print(f"Connecting to kernel using connection file: {self.connection_file_path}", arg_type="INFO")

        l_kernel_manager: QtKernelManager = QtKernelManager(connection_file=self.connection_file_path)
        l_kernel_manager.load_connection_file()
        l_kernel_manager.client_factory = QtKernelClient

        l_kernel_client: QtKernelClient = l_kernel_manager.client()
        l_kernel_client.start_channels()
        l_kernel_client.allow_stdin = False # input() would hang IDA: the cell waits on the main thread, that this window needs to show the prompt

        self.kernel_app = l_kernel_app
        self.kernel_manager = l_kernel_manager
        self.kernel_client = l_kernel_client

    def OnClose(self, arg_form: community_base._ida_kernwin.TWidget) -> None:
        """Called by IDA when the form is closed; tear down channels."""
        del arg_form # Not used but needed in prototype
        community_base.log_print("Closing Jupyter console form", arg_type="DEBUG")
        self._disconnect()
        self.parent_widget = None

    def _disconnect(self) -> None:
        """Stop the channels to the kernel and forget the console widget."""
        if self.kernel_client is not None:
            try:
                self.kernel_client.stop_channels()
            except Exception:  # noqa: BLE001 - best-effort cleanup
                community_base.log_print("Error stopping kernel client channels", arg_type="ERROR")
        self.kernel_app = None
        self.kernel_manager = None
        self.kernel_client = None
        self.jupyter_widget = None

class JupyterConsolePlugmod(community_base._ida_idaapi.plugmod_t):
    """Per-database plugin instance (IDA 9.x multi-plugin model)."""

    def __init__(self) -> None:
        super().__init__()
        self.form: Optional[JupyterConsoleForm] = None

    def run(self, arg_user_argument: int) -> int:
        del arg_user_argument # Not used but needed in prototype

        if self.form is None:
            self.form = JupyterConsoleForm()
        l_was_open: bool = self.form.parent_widget is not None
        self.form.Show(
            "HYPE Qt Console",
            options=(
                community_base._ida_kernwin.PluginForm.WOPN_TAB
                | community_base._ida_kernwin.PluginForm.WOPN_MENU
                | community_base._ida_kernwin.PluginForm.WOPN_RESTORE
                | community_base._ida_kernwin.PluginForm.WOPN_PERSIST
            ),
        )
        if l_was_open: self.form.reconnect_if_needed() # Else OnCreate() has just connected
        # Show() alone brings the tab/dock into view but does not guarantee
        # keyboard focus lands in the console; explicitly focus the widget
        # (or its input area, if qtconsole exposes one) so pressing the
        # hotkey again always drops the user straight into the prompt.
        if self.form.jupyter_widget is not None:
            l_focus_target = getattr(self.form.jupyter_widget, "_control", None) or self.form.jupyter_widget
            l_focus_target.setFocus()
        return 0

    def __del__(self) -> None:
        community_base.log_print("JupyterConsolePlugmod destructor called", arg_type="DEBUG")
        return

class JupyterConsolePlugin(community_base._ida_idaapi.plugin_t):
    flags = community_base._ida_idaapi.PLUGIN_MULTI
    comment = f"HYPE Qt Console - A Rich Jupyter console connected to an existing kernel. Version {__version__}"
    help = 'Opens a window inside IDA Pro that connects to the ipykernel started by this IDA Pro'
    wanted_name = "HYPE Qt Console"
    wanted_hotkey = "Ctrl-Alt-J"

    def init(self) -> Optional[JupyterConsolePlugmod]:
        ''' IDA calls this to load the plugin. The console is a Qt window, so without the GUI (idalib/ida_domain or idat) the plugin is skipped.

        @return A JupyterConsolePlugmod(), or None (== PLUGIN_SKIP) when there is no GUI
        '''
        if not _G_IDA_HAS_GUI:
            community_base.log_print("HYPE Qt Console: no GUI (idalib/ida_domain or idat), the plugin is skipped", arg_type="INFO")
            return None # == PLUGIN_SKIP
        return JupyterConsolePlugmod()

def PLUGIN_ENTRY() -> community_base._ida_idaapi.plugin_t:
    return JupyterConsolePlugin()
