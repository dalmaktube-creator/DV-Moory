"""Experimental guest-side UI; VM detection is not an isolation guarantee."""
import os
import queue
import subprocess
import threading
import tkinter as tk
from pathlib import Path
from tkinter import filedialog, messagebox, ttk
from worker import base_url, work_once


from worker_core import looks_like_windows_vm

root=tk.Tk(); root.title('Moory isolated lab - experimental'); root.geometry('690x390'); root.minsize(640,360)
frame=ttk.Frame(root,padding=18);frame.pack(fill='both',expand=True)
ttk.Label(frame,text='Moory isolated lab — VM worker',font=('Segoe UI',15,'bold')).pack(anchor='w')
ttk.Label(frame,text='Run only inside a dedicated VM. Do not share host drives, clipboard or credentials.',wraplength=630).pack(anchor='w',pady=(6,12))
form=ttk.Frame(frame);form.pack(fill='x')
ttk.Label(form,text='Server HTTPS origin').grid(row=0,column=0,sticky='w',pady=4)
origin=ttk.Entry(form);origin.grid(row=0,column=1,columnspan=2,sticky='ew',padx=10)
ttk.Label(form,text='Worker key (hex)').grid(row=1,column=0,sticky='w',pady=4)
key=ttk.Entry(form,show='•');key.grid(row=1,column=1,columnspan=2,sticky='ew',padx=10)
ttk.Label(form,text='Isolated project folder').grid(row=2,column=0,sticky='w',pady=4)
workspace=ttk.Entry(form);workspace.grid(row=2,column=1,sticky='ew',padx=10)
def browse():
    p=filedialog.askdirectory(title='Select a project copy inside the VM')
    if p: workspace.delete(0,tk.END);workspace.insert(0,p)
ttk.Button(form,text='Browse…',command=browse).grid(row=2,column=2)
form.columnconfigure(1,weight=1)
confirmed=tk.BooleanVar(value=False)
ttk.Checkbutton(frame,variable=confirmed,text='This is a dedicated VM with no host drives or personal files shared.').pack(anchor='w',pady=10)
allow_tests=tk.BooleanVar(value=False)
ttk.Checkbutton(frame,variable=allow_tests,text='Allow this VM to run Python unittest tests (executes project code).').pack(anchor='w')
status=tk.StringVar(value='Stopped. The worker key stays in memory only.')
ttk.Label(frame,textvariable=status,wraplength=620).pack(anchor='w',pady=4)
controls=ttk.Frame(frame);controls.pack(anchor='w',pady=5)
stop_event=threading.Event(); events=queue.Queue(); thread=None

def run_worker(url, secret, folder, tests_allowed):
    events.put('Running. Waiting for lab jobs…')
    while not stop_event.is_set():
        try:
            did=work_once(url,secret,folder,allow_tests=tests_allowed)
            if did: events.put('A lab job completed.')
            if stop_event.wait(2 if did else 5): break
        except Exception:
            events.put('Connection error. Retrying; check server and key.')
            if stop_event.wait(10): break
    events.put('Stopped.')

def start():
    global thread
    if thread and thread.is_alive(): return
    if not confirmed.get(): return messagebox.showerror('Isolation required','Confirm the dedicated VM and no host sharing first.')
    if not looks_like_windows_vm(): return messagebox.showerror('VM required','A supported Windows virtual machine was not detected. Do not run on the personal host.')
    try:
        url=base_url(origin.get().strip()); secret=bytes.fromhex(key.get().strip())
        if len(secret)!=32: raise ValueError('The worker key must be exactly 64 hexadecimal characters.')
        folder=Path(workspace.get()).resolve(strict=True)
        if not folder.is_dir() or folder == Path(folder.anchor): raise ValueError('Choose a dedicated project folder inside the VM.')
    except (ValueError,OSError) as e: return messagebox.showerror('Check settings',str(e))
    key.delete(0,tk.END)
    stop_event.clear();thread=threading.Thread(target=run_worker,args=(url,secret,folder,allow_tests.get()),daemon=True);thread.start()

def stop(): stop_event.set();status.set('Stopping…')
def drain():
    try:
        while True: status.set(events.get_nowait())
    except queue.Empty: pass
    root.after(300,drain)
def close(): stop_event.set();root.destroy()
ttk.Button(controls,text='Start',command=start).pack(side='left',padx=(0,8))
ttk.Button(controls,text='Stop',command=stop).pack(side='left')
root.protocol('WM_DELETE_WINDOW',close);root.after(300,drain);root.mainloop()
