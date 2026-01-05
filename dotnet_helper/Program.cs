using System;
using System.Collections.Generic;
using System.Linq;
using System.Text;
using System.Text.Json;
using dnlib.DotNet;
using dnlib.DotNet.Emit;

class MethodInfoOutput
{
    public string Name { get; set; } = "";
    public string FullName { get; set; } = "";
    public string Signature { get; set; } = "";
    public string Attributes { get; set; } = "";
    public string IL { get; set; } = "";
}

class TypeInfoOutput
{
    public string FullName { get; set; } = "";
    public List<MethodInfoOutput> Methods { get; set; } = new List<MethodInfoOutput>();
}

class Program
{
    static int Main(string[] args)
    {
        if (args.Length == 0)
        {
            Console.Error.WriteLine("Usage: DotNetHelper <assembly-path>");
            return 2;
        }

        string path = args[0];
        try
        {
            ModuleDefMD module = null;
            try
            {
                module = ModuleDefMD.Load(path);
            }
            catch (Exception loadEx)
            {
                // If the target is an EXE that is actually a native host, try the sibling DLL
                if (path.EndsWith(".exe", StringComparison.OrdinalIgnoreCase))
                {
                    var dllPath = System.IO.Path.Combine(System.IO.Path.GetDirectoryName(path) ?? "", System.IO.Path.GetFileNameWithoutExtension(path) + ".dll");
                    if (System.IO.File.Exists(dllPath))
                    {
                        Console.Error.WriteLine("INFO: failed to load EXE, attempting sibling DLL: " + dllPath);
                        module = ModuleDefMD.Load(dllPath);
                    }
                    else
                    {
                        Console.Error.WriteLine("ERROR: " + loadEx.Message);
                        return 1;
                    }
                }
                else
                {
                    Console.Error.WriteLine("ERROR: " + loadEx.Message);
                    return 1;
                }
            }

            var typesOut = new List<TypeInfoOutput>();
            foreach (var type in module.GetTypes().Where(t => t.Name != "<Module>"))
            {
                var tOut = new TypeInfoOutput { FullName = type.FullName };
                foreach (var method in type.Methods)
                {
                    var mOut = new MethodInfoOutput
                    {
                        Name = method.Name,
                        FullName = method.FullName,
                        Signature = method.MethodSig?.ToString() ?? "",
                        Attributes = method.Attributes.ToString(),
                        IL = DumpMethodIL(method)
                    };
                    tOut.Methods.Add(mOut);
                }
                typesOut.Add(tOut);
            }

            var options = new JsonSerializerOptions { WriteIndented = false };
            string json = JsonSerializer.Serialize(typesOut, options);
            Console.Out.Write(json);
            return 0;
        }
        catch (Exception ex)
        {
            Console.Error.WriteLine("ERROR: " + ex.Message);
            return 1;
        }
    }

    static string DumpMethodIL(MethodDef method)
    {
        var sb = new StringBuilder();
        sb.AppendLine($"// Method: {method.FullName}");
        sb.AppendLine($"// Attributes: {method.Attributes}");
        if (method.HasBody && method.Body.HasInstructions)
        {
            var body = method.Body;
            if (body.HasVariables)
            {
                sb.AppendLine("// Locals:");
                foreach (var local in body.Variables)
                    sb.AppendLine($"//   {local.Index}: {local.Type}");
            }

            foreach (var instr in body.Instructions)
            {
                sb.AppendLine(FormatInstruction(instr));
            }

            if (body.HasExceptionHandlers)
            {
                sb.AppendLine("// Exception handlers:");
                foreach (var eh in body.ExceptionHandlers)
                {
                    sb.AppendLine($"//  {eh.HandlerType} try:{Offset(eh.TryStart)}-{Offset(eh.TryEnd)} handler:{Offset(eh.HandlerStart)}-{Offset(eh.HandlerEnd)}");
                }
            }
        }
        else
        {
            sb.AppendLine("// No IL body (abstract or external).");
        }
        return sb.ToString();
    }

    static string FormatInstruction(Instruction instr)
    {
        string op = instr.OpCode.Name.PadRight(12);
        string operand = FormatOperand(instr.Operand);
        return $"{Offset(instr)}: {op} {operand}".TrimEnd();
    }

    static string Offset(Instruction instr) => $"IL_{instr.Offset:X4}";

    static string FormatOperand(object? operand)
    {
        if (operand == null) return "";
        if (operand is Instruction target) return Offset(target);
        if (operand is Instruction[] targets) return string.Join(", ", targets.Select(Offset));
        if (operand is IMethod m) return m.FullName;
        if (operand is IField f) return f.FullName;
        if (operand is IType t) return t.FullName;
        if (operand is IMemberRef mr) return mr.FullName;
        if (operand is string s) return $"\"{s}\"";
        return operand.ToString() ?? "";
    }
}