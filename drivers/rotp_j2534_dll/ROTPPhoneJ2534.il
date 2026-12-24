.assembly extern mscorlib { .ver 4:0:0:0 }
.assembly extern ROTPBridgeCore {}
.assembly ROTPPhoneJ2534 {}
.module ROTPPhoneJ2534.dll
.corflags 0x00000002

.vtfixup [14] int32 fromunmanaged at VT_01
.data VT_01 = int32[14]

.method public static int32 modopt([mscorlib]System.Runtime.CompilerServices.CallConvStdcall) PassThruOpen(native int, native int) cil managed {
    .vtentry 1 : 1
    .export [1] as PassThruOpen
    ldarg.0
    ldarg.1
    call int32 [ROTPBridgeCore]RotpJ2534.Bridge::PassThruOpen(native int, native int)
    ret
}
.method public static int32 modopt([mscorlib]System.Runtime.CompilerServices.CallConvStdcall) PassThruClose(int32) cil managed {
    .vtentry 1 : 2
    .export [2] as PassThruClose
    ldarg.0
    call int32 [ROTPBridgeCore]RotpJ2534.Bridge::PassThruClose(int32)
    ret
}
.method public static int32 modopt([mscorlib]System.Runtime.CompilerServices.CallConvStdcall) PassThruConnect(int32, int32, int32, int32, native int) cil managed {
    .vtentry 1 : 3
    .export [3] as PassThruConnect
    ldarg.0
    ldarg.1
    ldarg.2
    ldarg.3
    ldarg.s 4
    call int32 [ROTPBridgeCore]RotpJ2534.Bridge::PassThruConnect(int32, int32, int32, int32, native int)
    ret
}
.method public static int32 modopt([mscorlib]System.Runtime.CompilerServices.CallConvStdcall) PassThruDisconnect(int32) cil managed {
    .vtentry 1 : 4
    .export [4] as PassThruDisconnect
    ldarg.0
    call int32 [ROTPBridgeCore]RotpJ2534.Bridge::PassThruDisconnect(int32)
    ret
}
.method public static int32 modopt([mscorlib]System.Runtime.CompilerServices.CallConvStdcall) PassThruReadMsgs(int32, native int, native int, int32) cil managed {
    .vtentry 1 : 5
    .export [5] as PassThruReadMsgs
    ldarg.0
    ldarg.1
    ldarg.2
    ldarg.3
    call int32 [ROTPBridgeCore]RotpJ2534.Bridge::PassThruReadMsgs(int32, native int, native int, int32)
    ret
}
.method public static int32 modopt([mscorlib]System.Runtime.CompilerServices.CallConvStdcall) PassThruWriteMsgs(int32, native int, native int, int32) cil managed {
    .vtentry 1 : 6
    .export [6] as PassThruWriteMsgs
    ldarg.0
    ldarg.1
    ldarg.2
    ldarg.3
    call int32 [ROTPBridgeCore]RotpJ2534.Bridge::PassThruWriteMsgs(int32, native int, native int, int32)
    ret
}
.method public static int32 modopt([mscorlib]System.Runtime.CompilerServices.CallConvStdcall) PassThruStartPeriodicMsg(int32, native int, native int, int32) cil managed {
    .vtentry 1 : 7
    .export [7] as PassThruStartPeriodicMsg
    ldarg.0
    ldarg.1
    ldarg.2
    ldarg.3
    call int32 [ROTPBridgeCore]RotpJ2534.Bridge::PassThruStartPeriodicMsg(int32, native int, native int, int32)
    ret
}
.method public static int32 modopt([mscorlib]System.Runtime.CompilerServices.CallConvStdcall) PassThruStopPeriodicMsg(int32, int32) cil managed {
    .vtentry 1 : 8
    .export [8] as PassThruStopPeriodicMsg
    ldarg.0
    ldarg.1
    call int32 [ROTPBridgeCore]RotpJ2534.Bridge::PassThruStopPeriodicMsg(int32, int32)
    ret
}
.method public static int32 modopt([mscorlib]System.Runtime.CompilerServices.CallConvStdcall) PassThruStartMsgFilter(int32, int32, native int, native int, native int, native int) cil managed {
    .vtentry 1 : 9
    .export [9] as PassThruStartMsgFilter
    ldarg.0
    ldarg.1
    ldarg.2
    ldarg.3
    ldarg.s 4
    ldarg.s 5
    call int32 [ROTPBridgeCore]RotpJ2534.Bridge::PassThruStartMsgFilter(int32, int32, native int, native int, native int, native int)
    ret
}
.method public static int32 modopt([mscorlib]System.Runtime.CompilerServices.CallConvStdcall) PassThruStopMsgFilter(int32, int32) cil managed {
    .vtentry 1 : 10
    .export [10] as PassThruStopMsgFilter
    ldarg.0
    ldarg.1
    call int32 [ROTPBridgeCore]RotpJ2534.Bridge::PassThruStopMsgFilter(int32, int32)
    ret
}
.method public static int32 modopt([mscorlib]System.Runtime.CompilerServices.CallConvStdcall) PassThruSetProgrammingVoltage(int32, int32, int32) cil managed {
    .vtentry 1 : 11
    .export [11] as PassThruSetProgrammingVoltage
    ldarg.0
    ldarg.1
    ldarg.2
    call int32 [ROTPBridgeCore]RotpJ2534.Bridge::PassThruSetProgrammingVoltage(int32, int32, int32)
    ret
}
.method public static int32 modopt([mscorlib]System.Runtime.CompilerServices.CallConvStdcall) PassThruReadVersion(int32, native int, native int, native int) cil managed {
    .vtentry 1 : 12
    .export [12] as PassThruReadVersion
    ldarg.0
    ldarg.1
    ldarg.2
    ldarg.3
    call int32 [ROTPBridgeCore]RotpJ2534.Bridge::PassThruReadVersion(int32, native int, native int, native int)
    ret
}
.method public static int32 modopt([mscorlib]System.Runtime.CompilerServices.CallConvStdcall) PassThruGetLastError(native int) cil managed {
    .vtentry 1 : 13
    .export [13] as PassThruGetLastError
    ldarg.0
    call int32 [ROTPBridgeCore]RotpJ2534.Bridge::PassThruGetLastError(native int)
    ret
}
.method public static int32 modopt([mscorlib]System.Runtime.CompilerServices.CallConvStdcall) PassThruIoctl(int32, int32, native int, native int) cil managed {
    .vtentry 1 : 14
    .export [14] as PassThruIoctl
    ldarg.0
    ldarg.1
    ldarg.2
    ldarg.3
    call int32 [ROTPBridgeCore]RotpJ2534.Bridge::PassThruIoctl(int32, int32, native int, native int)
    ret
}
