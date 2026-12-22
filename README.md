# HYPE — Here's Your Python Executor

A real Jupyter kernel running *inside* IDA Pro, so you can drive `idc`/`idaapi`/`ida_*` (and anything built on top of them, like [community_base](https://github.com/Harding-Stardust/community_base) from a proper Jupyter console with support for tab completion, history, rich output, multiple simultaneous clients.

Two plugins with different responsibilites:

| Plugin | What it does |
|---|---|
| **`hype.py`** | Starts the actual `ipykernel` inside IDA on a fixed connection file. This is the whole thing — a socket you can connect to from anywhere. No UI. |
| **`hype_qtconsole.py`** | *Optional.* A dockable Qt widget inside IDA that connects to the kernel started by `hype.py`, so you get a Jupyter console docked in the IDA window itself instead of (or in addition to) an external terminal. |

You only need `hype.py` to get a working kernel. `hype_qtconsole.py` is a convenience client for people who want the console embedded in IDA rather than in a separate window.

## Why

IDA's built-in Python console is fine for one-liners but has no real tab completion, no persistent rich history, no `%magic`, and only one client at a time. HYPE gives you a powerful `ipykernel` so you can connect `jupyter console`, `jupyter qtconsole`, JupyterLab (untested), VS Code's Jupyter extension (untested), or anything else that speaks the Jupyter protocol, straight into a live IDA session, from the same machine or over the network.

## Architecture

- `hype.py` starts an `ipykernel` on a background thread with fixed, predictable ports, and writes a standard Jupyter connection file so any Jupyter client can attach.
- IDA's API is only safe to call from IDA's *main* thread. The kernel's networking (zmq, message dispatch, heartbeat) has to stay on its own thread. `MainThreadKernel` bridges this: every cell you execute is transparently hopped over to IDA's main thread via `community_base.idaapi_execute_sync()`, run there, and the result is hopped back so there is no manual wrapping needed in your own code.
- Because of this, long-running cells block IDA's UI for their duration, exactly like any other synchronous IDA script would.
- `hype_qtconsole.py` never starts a kernel itself. It opens a `qtconsole` client against the kernel that `hype.py` runs in the same IDA process, the same thing `jupyter console --existing <file>` does, but docked inside IDA. It never connects to a kernel in another IDA.

### Port handling

HYPE tries a fixed default port block first (`17001`–`17005`: shell/iopub/stdin/hb/control) so the common single-IDA-instance case always lands on the same, predictable ports. If that block is already taken (most likely by another IDA process also running HYPE) it then searches upward in steps of 1000 until it finds a free block, and writes a PID-suffixed connection file (`hype_jupyter_connection_<pid>.json`) instead of the default one. `hype_qtconsole.py` always uses the kernel in its own IDA process, whatever port it got. This is so you can have multiple IDA processes running at the same time and still connect to each of the Jupyter kernels.

### Authentication

The kernel session is HMAC-authenticated by default using a random key that is generated every time IDA starts and stored in the connection file, same as any standard Jupyter kernel. Everyone who can read that file can run code in your IDA, so keep it private.

You can turn off the authentication by setting `g_use_auth = False` in `hype.py`, but only when the kernel listens on 127.0.0.1. It is always on when the kernel can be reached from the network.

### Connecting from another host

By default the kernel only listens on 127.0.0.1. To reach it from another host, change one of these in `hype.py`:

| Setting | What it does |
|---|---|
| `g_bind_to_lan = True` | Listens on the address that the host name resolves to |
| `g_bind_ip_override = "192.168.1.10"` | Listens on exactly that IPv4 address. `"0.0.0.0"` is all addresses, the connection file then says 127.0.0.1 and you have to change `ip` in the copy you use on the other host |

Copy the connection file to the other host and use it there.

The traffic is encrypted (CurveZMQ) when the kernel listens on anything other than 127.0.0.1, since the key above only stops others from running code and not from reading the output. That needs a new `ipykernel` in IDA (7.3.0 is tested) and a new `jupyter_client` on the other host (8.9.1 is tested). If `ipykernel` is too old you get a warning in the log and the traffic is NOT encrypted. `g_use_encryption` in `hype.py` can turn it on or off.

### rc files

HYPE loads `hyperc.py` from your IDA user directory (found by `community_base.ida_user_dir()`) when the kernel starts, and again every time you open a new IDB in the same IDA.

A `hyperc.py` next to the IDB is NOT loaded, on purpose: it comes from wherever the IDB came from and could be malicious. If you want different settings for different IDBs, look at `community_base.input_file.idb_path` in the global `hyperc.py`. For the same reason, HYPE does not add the current directory to `sys.path`.

The file is `exec()`'d directly into the kernel's own namespace, so anything it defines or imports is immediately available in every cell you type afterwards — handy for auto-importing `community_base`, project-specific helpers, etc. Call `hype_reload_rc_files()` from inside the console at any time to re-run it without restarting IDA (useful while you're actively editing your rc file).

## Requirements

- IDA Pro 9.x (atm only tested on 9.4), with IDA's bundled Python (3.14) on Windows 10.
- [community_base](https://github.com/Harding-Stardust/community_base) required by both plugins since it is my glue between my code and IDAs Python API.
- `hype.py`:
  ```
  pip install --upgrade ipykernel
  ```
- `hype_qtconsole.py` (only if you want the docked widget):
  ```
  pip install --upgrade qtconsole jupyter_client
  ```

Make sure you are installing the packages in the virtual environment that IDA is running in.

## Installation

Drop `hype.py` (and, optionally, `hype_qtconsole.py`) into your IDA plugins folder, e.g.:

```python
import idaapi; print(idaapi.get_ida_subdirs("plugins")[0]) # On Windows that is %APPDATA%\Hex-Rays\IDA Pro\plugins\
```

Restart IDA. `hype.py` starts its kernel automatically when it loads.

## Usage

### Connect from outside IDA Pro

`hype.py` prints the connection file path to the log on startup. Point any Jupyter client at it:

```
jupyter console --existing "%APPDATA%\Hex-Rays\IDA Pro\hype_jupyter_connection.json"
```

Or `jupyter qtconsole --existing ...`, or open it from JupyterLab (untested), VS Code (untested), etc. If the default port block was taken (e.g. a second IDA instance), use the PID-specific file instead. The log message on startup tells you exactly which file to use.

### Connect from inside IDA Pro (docked console)

With `hype_qtconsole.py` installed, open **Edit → Plugins → HYPE Qt Console** (default hotkey `Ctrl-Alt-J`). This docks a window inside IDA connected to the same kernel `hype.py` already started, just another client on the same session. You can have this docked console *and* an external `jupyter console` attached at the same time; they share state.

The docked console uses qtconsole's built-in dark theme by default but it is easy to turn off by settings `_G_USE_DARK_STYLE = False` at the top of `hype_qtconsole.py`.

### If the kernel has stopped

A client can shut down the kernel (e.g. "Shut down kernel" in Jupyter). Choose **Edit → Plugins → HYPE** to start it again. The programs that IDA has started, e.g. the one you are debugging, are not affected.

## Notes

- `input()`, `%debug` and `pdb` work from an external client, but IDA is frozen until you answer. HYPE gives up after 120 seconds (`g_input_timeout` in `hype.py`), or when you copy `abort.ida` to the clipboard.
- `input()`, `%debug` and `pdb` do not work in the docked console, you get a `StdinNotImplementedError`. The cell and the console window use the same thread, so IDA would hang.
- Every code you run (from any client) executes on IDA's main thread and will block IDA's UI while it runs, same as `idc.exec()`/`idaapi.execute_sync`. This is unavoidable given IDA's threading model; it's not a bug in HYPE.
- Both plugins use the `PLUGIN_MULTI` model (one instance per open database), matching IDA 9.x's multi-database plugin architecture.

## Credits

I would want to give a huge thank you to [ipyida](https://github.com/eset/ipyida) by ESET.
I love that plugin but it has given me so much headache in the past, specially that it requires very outdated Jupyter-client (`jupyter-client<6.1.13`) so I wrote this as much as a fix as a tribute!


## License

GPL 3.0
