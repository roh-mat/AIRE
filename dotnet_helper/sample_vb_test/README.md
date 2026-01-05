Sample VB.NET test project for the IL disassembler

Build & run

1. Build (debug):

```powershell
cd dotnet_helper\sample_vb_test
dotnet build
```

2. Publish a self-contained exe (optional, recommended for testing with the Python GUI):

```powershell
cd dotnet_helper\sample_vb_test
dotnet publish -c Release -r win-x64 -o ..\bin\Release\net7.0\win-x64\publish --self-contained false
```

3. Run the published exe (or point the GUI to the built .dll via the Python app which will use `dotnet` to run it):

```powershell
dotnet_helper\sample_vb_test\bin\Release\net7.0\win-x64\publish\sample_vb_test.exe
```

This program includes a few methods (Add, PrintHello, RiskyDivide, GenericIdentity, Factorial) to exercise IL output and exception handlers.
