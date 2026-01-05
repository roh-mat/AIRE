import json
import os
import subprocess
import sys
import tkinter as tk
from tkinter import filedialog, messagebox, ttk

# External analyzer endpoint agent
import explain_agent

ROOT = os.path.dirname(__file__)

def find_helper():
    # Locate the helper exe/dll from the python_app location.
    helper_root = os.path.abspath(os.path.join(ROOT, ".."))
    candidates = [
        os.path.join(helper_root, "bin", "Release", "net7.0", "win-x64", "publish", "DotNetHelper.exe"),
        os.path.join(helper_root, "bin", "Release", "net7.0", "DotNetHelper.dll"),
        os.path.join(helper_root, "bin", "Debug",   "net7.0", "DotNetHelper.dll"),
        os.path.join(helper_root, "bin", "Release", "net7.0", "win-x64", "DotNetHelper.dll"),
    ]
    for c in candidates:
        if os.path.exists(c):
            if c.lower().endswith('.dll'):
                return ["dotnet", c]
            return c
    # Final fallback: run the project with `dotnet run` (slower)
    return ["dotnet", "run", "--project", helper_root, "--"]

class App(tk.Tk):
    def __init__(self):
        super().__init__()
        self.title("VB/.NET IL Disassembler")
        self.geometry("1000x700")

        # --- Menu bar ---
        menubar = tk.Menu(self)
        filemenu = tk.Menu(menubar, tearoff=0)
        filemenu.add_command(label="Open...", command=self.open_file)
        filemenu.add_separator()
        filemenu.add_command(label="Exit", command=self.quit)
        menubar.add_cascade(label="File", menu=filemenu)

        viewmenu = tk.Menu(menubar, tearoff=0)
        menubar.add_cascade(label="View", menu=viewmenu)

        helpmenu = tk.Menu(menubar, tearoff=0)
        helpmenu.add_command(label="About", command=lambda: messagebox.showinfo("About", "VB IL Disassembler - Python GUI"))
        menubar.add_cascade(label="Help", menu=helpmenu)

        self.config(menu=menubar)

        # --- Toolbar ---
        toolbar = tk.Frame(self, relief='raised', bd=1)
        toolbar.pack(side=tk.TOP, fill=tk.X)

        open_btn = tk.Button(toolbar, text="📂 Open", command=self.open_file)
        open_btn.pack(side=tk.LEFT, padx=4, pady=4)

        copy_btn = tk.Button(toolbar, text="📋 Copy IL", command=self.copy_il)
        copy_btn.pack(side=tk.LEFT, padx=4)

        analyze_btn = tk.Button(toolbar, text="🔍 Analyze", command=self.send_current_method)
        analyze_btn.pack(side=tk.LEFT, padx=4)

        self.search_var = tk.StringVar()
        search_entry = tk.Entry(toolbar, textvariable=self.search_var, width=30)
        search_entry.pack(side=tk.LEFT, padx=(8,2))
        search_entry.bind('<Return>', lambda e: self.search_next())

        find_btn = tk.Button(toolbar, text="Find Next", command=self.search_next)
        find_btn.pack(side=tk.LEFT, padx=2)
        prev_btn = tk.Button(toolbar, text="Find Prev", command=self.search_prev)
        prev_btn.pack(side=tk.LEFT, padx=2)



        # --- Main panes: tree on left, notebook on right ---
        self.paned = ttk.Panedwindow(self, orient=tk.HORIZONTAL)
        self.paned.pack(fill=tk.BOTH, expand=True)

        left_frame = ttk.Frame(self.paned, width=300)
        self.paned.add(left_frame, weight=1)

        right_frame = ttk.Frame(self.paned)
        self.paned.add(right_frame, weight=3)

        self.tree = ttk.Treeview(left_frame)
        self.tree.pack(fill=tk.BOTH, expand=True, padx=4, pady=4)
        self.tree.bind("<<TreeviewSelect>>", self.on_select)
        self.tree.column("#0", width=300)

        # Notebook with tabs
        self.notebook = ttk.Notebook(right_frame)
        self.notebook.pack(fill=tk.BOTH, expand=True)

        # IL tab
        il_frame = ttk.Frame(self.notebook)
        self.il_text = tk.Text(il_frame, wrap=tk.NONE, font=("Consolas", 10))
        self.il_text.pack(fill=tk.BOTH, expand=True)
        self.notebook.add(il_frame, text='IL')

        # JSON tab
        json_frame = ttk.Frame(self.notebook)
        self.json_text = tk.Text(json_frame, wrap=tk.NONE, font=("Consolas", 10), foreground='#666')
        self.json_text.pack(fill=tk.BOTH, expand=True)
        self.notebook.add(json_frame, text='JSON')

        # Metadata tab
        meta_frame = ttk.Frame(self.notebook)
        self.meta_text = tk.Text(meta_frame, wrap=tk.WORD, font=("Segoe UI", 10))
        self.meta_text.pack(fill=tk.BOTH, expand=True)
        self.notebook.add(meta_frame, text='Metadata')

        # Analysis tab
        analysis_frame = ttk.Frame(self.notebook)
        self.analysis_text = tk.Text(analysis_frame, wrap=tk.NONE, font=("Consolas", 10))
        ay = ttk.Scrollbar(analysis_frame, orient='vertical', command=self.analysis_text.yview)
        ax = ttk.Scrollbar(analysis_frame, orient='horizontal', command=self.analysis_text.xview)
        self.analysis_text.configure(yscroll=ay.set, xscroll=ax.set)
        self.analysis_text.pack(fill=tk.BOTH, expand=True, side=tk.LEFT)
        ay.pack(side=tk.RIGHT, fill=tk.Y)
        ax.pack(side=tk.BOTTOM, fill=tk.X)
        self.notebook.add(analysis_frame, text='Analysis')

        # Separator and status bar at bottom (sunken)
        sep = ttk.Separator(self, orient='horizontal')
        sep.pack(side=tk.BOTTOM, fill=tk.X)
        self.status_var = tk.StringVar()
        self.status_var.set('Ready')
        status_frame = tk.Frame(self, relief='sunken', bd=1)
        status_frame.pack(side=tk.BOTTOM, fill=tk.X)
        status_label = tk.Label(status_frame, textvariable=self.status_var, anchor='w', padx=6)
        status_label.pack(fill=tk.X)

        # Search helpers
        self.method_map = {}  # node_id -> method IL
        self.json_map = {}    # node_id -> full method dict
        self._last_search = ''
        self._search_indices = []
        self._search_pos = 0

        # Context menus
        self.tree.bind('<Button-3>', self._on_tree_right_click)
        self.il_text.bind('<Button-3>', self._on_text_right_click)

    def open_file(self):
        path = filedialog.askopenfilename(title="Open .NET Assembly", filetypes=[("Assemblies", "*.exe;*.dll"), ("All files", "*.*")])
        if not path:
            return
        self.open_path(path)

    def set_status(self, text: str):
        """Set the status bar message."""
        self.status_var.set(text)

    def clear_status(self):
        self.set_status('Ready')

    def open_path(self, path: str):
        """Open an assembly path (used by Open... and command-line arg)."""
        helper = find_helper()
        cmd = helper[:] if isinstance(helper, list) else [helper]
        cmd.append(path)
        try:
            proc = subprocess.run(cmd, stdout=subprocess.PIPE, stderr=subprocess.PIPE, check=False)
            if proc.returncode != 0:
                # show error and set status
                stderr_text = proc.stderr.decode(errors="replace") or "Helper failed"
                messagebox.showerror("Error", stderr_text)
                self.set_status(f"ERROR: {stderr_text.splitlines()[0]}")
                return
            # If helper wrote useful info to stderr (like INFO: tried sibling DLL), show it in status bar
            if proc.stderr:
                try:
                    stderr_text = proc.stderr.decode(errors="replace").strip()
                    if stderr_text:
                        # Use first non-empty line as short status and keep full text in the tooltip
                        first_line = stderr_text.splitlines()[0]
                        self.set_status(first_line)
                except Exception:
                    pass
            data = json.loads(proc.stdout.decode())
            # remember parsed JSON for analysis
            self._last_parsed = data
            self.populate_tree(data)
            self.clear_status()
        except FileNotFoundError as e:
            messagebox.showerror("Error", f"Could not run helper: {e}")
            self.set_status("ERROR: helper not found")
        except json.JSONDecodeError as e:
            err = f"Failed to parse helper output: {e}\n\nHelper stderr:\n{proc.stderr.decode(errors='replace') if proc and proc.stderr else ''}"
            messagebox.showerror("Error", err)
            self.set_status("ERROR: invalid helper output")
        except Exception as e:
            messagebox.showerror("Error", str(e))
            self.set_status(f"ERROR: {str(e)}")

    def populate_tree(self, data):
        self.tree.delete(*self.tree.get_children())
        self.method_map.clear()
        for t in data:
            tnode = self.tree.insert("", "end", text=t.get("FullName", ""))
            for m in t.get("Methods", []):
                label = f"{m.get('Name','')} {m.get('Signature','')}"
                mid = self.tree.insert(tnode, "end", text=label)
                self.method_map[mid] = m.get("IL", "// no IL")
                self.json_map[mid] = m
        self.il_text.delete(1.0, tk.END)
        self.clear_search_highlight()
        self.clear_status()

    def clear_search_highlight(self):
        try:
            self.il_text.tag_remove('search', '1.0', tk.END)
        except Exception:
            pass
        self._search_indices = []
        self._search_pos = 0

    def _find_all_indices(self, needle: str):
        self.clear_search_highlight()
        if not needle:
            return []
        start = '1.0'
        indices = []
        while True:
            pos = self.il_text.search(needle, start, nocase=1, stopindex=tk.END)
            if not pos:
                break
            end = f"{pos}+{len(needle)}c"
            indices.append((pos, end))
            start = end
        # highlight all
        for s, e in indices:
            self.il_text.tag_add('search', s, e)
        self.il_text.tag_config('search', background='yellow')
        self._search_indices = indices
        self._search_pos = 0
        return indices

    def search_next(self):
        needle = self.search_var.get()
        if not needle:
            return
        if needle != self._last_search:
            self._find_all_indices(needle)
            self._last_search = needle
        if not self._search_indices:
            self.set_status('No matches')
            return
        # move to _search_pos
        s, e = self._search_indices[self._search_pos]
        self.il_text.see(s)
        self.il_text.mark_set('insert', s)
        # select
        self.il_text.tag_remove('sel', '1.0', tk.END)
        self.il_text.tag_add('sel', s, e)
        self._search_pos = (self._search_pos + 1) % len(self._search_indices)
        self.set_status(f"Match {self._search_pos}/{len(self._search_indices)}")

    def search_prev(self):
        needle = self.search_var.get()
        if not needle:
            return
        if needle != self._last_search:
            self._find_all_indices(needle)
            self._last_search = needle
        if not self._search_indices:
            self.set_status('No matches')
            return
        self._search_pos = (self._search_pos - 1) % len(self._search_indices)
        s, e = self._search_indices[self._search_pos]
        self.il_text.see(s)
        self.il_text.mark_set('insert', s)
        self.il_text.tag_remove('sel', '1.0', tk.END)
        self.il_text.tag_add('sel', s, e)
        self.set_status(f"Match {self._search_pos + 1}/{len(self._search_indices)}")

    def copy_il(self):
        try:
            sel = self.il_text.get(tk.SEL_FIRST, tk.SEL_LAST)
        except Exception:
            sel = None
        if not sel:
            sel = self.il_text.get('1.0', tk.END)
        self.clipboard_clear()
        self.clipboard_append(sel)
        self.set_status('IL copied to clipboard')

    def syntax_highlight_il(self):
        # Simple highlighting: offsets, opcodes and comments
        self.il_text.tag_remove('offset', '1.0', tk.END)
        self.il_text.tag_remove('opcode', '1.0', tk.END)
        self.il_text.tag_remove('comment', '1.0', tk.END)
        text = self.il_text.get('1.0', tk.END)
        lines = text.splitlines()
        line_no = 1
        for line in lines:
            if not line:
                line_no += 1
                continue
            # comment lines starting with //
            if line.strip().startswith('//'):
                start = f"{line_no}.0"
                end = f"{line_no}.end"
                self.il_text.tag_add('comment', start, end)
            else:
                # look for IL offset
                if 'IL_' in line:
                    try:
                        idx = line.index('IL_')
                        start = f"{line_no}.{idx}"
                        end = f"{line_no}.{idx+7}"
                        self.il_text.tag_add('offset', start, end)
                    except Exception:
                        pass
                # opcode after ':'
                if ':' in line:
                    try:
                        parts = line.split(':', 1)[1].strip()
                        opcode = parts.split()[0]
                        # find opcode position in line
                        pos = line.find(opcode)
                        if pos >= 0:
                            s = f"{line_no}.{pos}"
                            e = f"{line_no}.{pos+len(opcode)}"
                            self.il_text.tag_add('opcode', s, e)
                    except Exception:
                        pass
            line_no += 1
        # configure tags (light theme colors)
        self.il_text.tag_config('offset', foreground='#666')
        self.il_text.tag_config('opcode', foreground='dark blue', font=('Consolas', 10, 'bold'))
        self.il_text.tag_config('comment', foreground='green')

    def populate_method_views(self, nid: str):
        method = self.json_map.get(nid)
        if not method:
            self.il_text.delete(1.0, tk.END)
            self.json_text.delete(1.0, tk.END)
            self.meta_text.delete(1.0, tk.END)
            return
        il = method.get('IL', '// no IL')
        self.il_text.delete(1.0, tk.END)
        self.il_text.insert(tk.END, il)
        self.syntax_highlight_il()

        # JSON view
        try:
            pretty = json.dumps(method, indent=2)
        except Exception:
            pretty = str(method)
        self.json_text.delete(1.0, tk.END)
        self.json_text.insert(tk.END, pretty)

        # Metadata simple text
        meta_lines = []
        meta_lines.append(f"Name: {method.get('Name')}\n")
        meta_lines.append(f"FullName: {method.get('FullName')}\n")
        meta_lines.append(f"Signature: {method.get('Signature')}\n")
        meta_lines.append(f"Attributes: {method.get('Attributes')}\n")
        self.meta_text.delete(1.0, tk.END)
        self.meta_text.insert(tk.END, '\n'.join(meta_lines))

    def _on_tree_right_click(self, event):
        iid = self.tree.identify_row(event.y)
        if not iid:
            return
        self.tree.selection_set(iid)
        menu = tk.Menu(self, tearoff=0)
        menu.add_command(label='Copy IL', command=lambda: self.copy_il())
        menu.add_command(label='Copy JSON', command=lambda: self._copy_json(iid))
        menu.add_command(label='Save IL...', command=lambda: self._save_il(iid))
        menu.tk_popup(event.x_root, event.y_root)

    def _on_text_right_click(self, event):
        menu = tk.Menu(self, tearoff=0)
        menu.add_command(label='Copy', command=lambda: self.event_generate('<<Copy>>'))
        menu.add_command(label='Select All', command=lambda: self.il_text.tag_add('sel', '1.0', tk.END))
        menu.add_command(label='Save...', command=self._save_current_il)
        menu.tk_popup(event.x_root, event.y_root)

    def _copy_json(self, iid):
        j = self.json_map.get(iid)
        if not j:
            return
        try:
            text = json.dumps(j, indent=2)
        except Exception:
            text = str(j)
        self.clipboard_clear()
        self.clipboard_append(text)
        self.set_status('JSON copied to clipboard')

    def _save_il(self, iid):
        il = self.method_map.get(iid)
        if not il:
            return
        path = filedialog.asksaveasfilename(defaultextension='.il', filetypes=[('IL files', '*.il'), ('Text files', '*.txt')])
        if not path:
            return
        with open(path, 'w', encoding='utf8') as f:
            f.write(il)
        self.set_status(f'Saved IL to {path}')

    def _save_current_il(self):
        try:
            sel = self.il_text.get(tk.SEL_FIRST, tk.SEL_LAST)
        except Exception:
            sel = self.il_text.get('1.0', tk.END)
        path = filedialog.asksaveasfilename(defaultextension='.il', filetypes=[('IL files', '*.il'), ('Text files', '*.txt')])
        if not path:
            return
        with open(path, 'w', encoding='utf8') as f:
            f.write(sel)
        self.set_status(f'Saved IL to {path}')

    def _ensure_authorized(self):
        if getattr(self, '_authorized', False):
            return True
        msg = ("By running automated analysis you confirm you are authorized to inspect this software. "
               "Do you confirm you have permission to analyze this assembly?")
        ok = messagebox.askyesno("Authorization required", msg)
        if ok:
            self._authorized = True
            return True
        return False

    def _ensure_endpoint_consent(self, endpoint: str) -> bool:
        msg = (f"You are about to send disassembly (IL) for a method to the external endpoint:\n{endpoint}\n\nDo you consent to send this data?")
        ok = messagebox.askyesno("Consent required", msg)
        return ok

    def send_current_method(self):
        """Format and send the selected method to the external analyzer endpoint."""
        if not hasattr(self, '_last_parsed') or not self._last_parsed:
            messagebox.showinfo("Info", "Open an assembly first")
            return
        if not self._ensure_authorized():
            messagebox.showwarning("Cancelled", "Send cancelled: authorization required")
            return
        sel = self.tree.selection()
        if not sel:
            messagebox.showinfo("Info", "Select a method in the left tree to analyze")
            return
        nid = sel[0]
        method = self.json_map.get(nid)
        if not method:
            messagebox.showinfo("Info", "Selected node has no method data")
            return
        endpoint = 'https://jj8078-aire-ai-analysis.hf.space/analyze'
        if not self._ensure_endpoint_consent(endpoint):
            messagebox.showwarning("Cancelled", "Analyze cancelled: consent required")
            return
        self.set_status('Analyzing method (sending)...')
        try:
            res = explain_agent.send_to_endpoint(method, endpoint=endpoint)
        except Exception as e:
            messagebox.showerror("Analyze failed", str(e))
            self.set_status('ERROR: analyze failed')
            return
        # show response in Analysis tab
        self.analysis_text.delete('1.0', tk.END)
        try:
            pretty = json.dumps(res, indent=2)
        except Exception:
            pretty = str(res)
        self.analysis_text.insert(tk.END, f"Analyzed at: {endpoint}\n\nResponse:\n{pretty}")
        self.notebook.select(self.analysis_text.master)
        self.set_status('Analyze complete')

    def on_select(self, event):
        sel = self.tree.selection()
        if not sel:
            return
        nid = sel[0]
        # populate IL + JSON + metadata
        self.populate_method_views(nid)

if __name__ == "__main__":
    app = App()
    # If a path is provided on the command line, open it right away (useful for testing)
    if len(sys.argv) > 1:
        path = sys.argv[1]
        if os.path.exists(path):
            app.open_path(path)
    app.mainloop()