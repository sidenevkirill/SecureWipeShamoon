@echo off
title Compiler SecureWipeShamoon
echo ================================================
echo SecureWipeShamoon - Compiler
echo ================================================
echo.

C:\Windows\Microsoft.NET\Framework64\v4.0.30319\csc.exe /target:winexe /reference:System.Windows.Forms.dll /reference:System.Drawing.dll /reference:System.dll Program.cs SecureWipe.cs

if %errorlevel% == 0 (
    echo.
    echo ✅ SUCCESS! File created: SecureWipeShamoon.exe
) else (
    echo.
    echo ❌ ERROR! Compilation failed.
)

pause
