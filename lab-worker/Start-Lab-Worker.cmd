@echo off
cd /d "%~dp0"
pyw -3 "%~dp0lab_gui.pyw"
if errorlevel 1 (
    echo Python with Tkinter is required inside the dedicated virtual machine.
    pause
)
