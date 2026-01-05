Imports System

Module Program
    Sub Main()
        Console.WriteLine("VB.NET IL Test Program")

        Dim c As New SampleClass()
        Dim sum As Integer = c.Add(5, 7)
        Console.WriteLine("Add(5,7) = " & sum)

        c.PrintHello("World")

        Try
            c.RiskyDivide(10, 0)
        Catch ex As Exception
            Console.WriteLine("Caught: " & ex.Message)
        End Try

        Dim id As Integer = c.GenericIdentity(Of Integer)(42)
        Console.WriteLine("GenericIdentity(Of Integer)(42) = " & id)

        Dim factorialResult As Integer = c.Factorial(6)
        Console.WriteLine("Factorial(6) = " & factorialResult)
    End Sub
End Module

Public Class SampleClass
    Public Function Add(a As Integer, b As Integer) As Integer
        Dim result As Integer = a + b
        Return result
    End Function

    Public Sub PrintHello(name As String)
        Dim msg As String = "Hello, " & name & "!"
        Console.WriteLine(msg)
    End Sub

    Public Function RiskyDivide(x As Integer, y As Integer) As Integer
        ' This method will generate a DivideByZeroException when y = 0
        Return x \ y
    End Function

    Public Function GenericIdentity(Of T)(value As T) As T
        Return value
    End Function

    Public Function Factorial(n As Integer) As Integer
        Dim acc As Integer = 1
        For i As Integer = 2 To n
            acc = acc * i
        Next
        Return acc
    End Function
End Class
