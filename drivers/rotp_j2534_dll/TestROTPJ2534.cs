using System;
using System.Runtime.InteropServices;
using System.Text;

class TestROTPJ2534 {
    [DllImport("ROTPPhoneJ2534.dll", CallingConvention = CallingConvention.StdCall)]
    static extern int PassThruOpen(IntPtr pName, out int devId);
    [DllImport("ROTPPhoneJ2534.dll", CallingConvention = CallingConvention.StdCall)]
    static extern int PassThruClose(int devId);
    [DllImport("ROTPPhoneJ2534.dll", CallingConvention = CallingConvention.StdCall)]
    static extern int PassThruReadVersion(int devId, StringBuilder fw, StringBuilder dll, StringBuilder api);
    [DllImport("ROTPPhoneJ2534.dll", CallingConvention = CallingConvention.StdCall)]
    static extern int PassThruIoctl(int chId, int ioctlId, IntPtr pIn, out int pOut);
    [DllImport("ROTPPhoneJ2534.dll", CallingConvention = CallingConvention.StdCall)]
    static extern int PassThruConnect(int devId, int proto, int flags, int baud, out int chId);
    [DllImport("ROTPPhoneJ2534.dll", CallingConvention = CallingConvention.StdCall)]
    static extern int PassThruDisconnect(int chId);
    [DllImport("ROTPPhoneJ2534.dll", CallingConvention = CallingConvention.StdCall)]
    static extern int PassThruStartMsgFilter(int chId, int fType, IntPtr pMask, IntPtr pPat, IntPtr pFc, out int fId);
    [DllImport("ROTPPhoneJ2534.dll", CallingConvention = CallingConvention.StdCall)]
    static extern int PassThruWriteMsgs(int chId, IntPtr pMsg, ref int numMsgs, int timeout);
    [DllImport("ROTPPhoneJ2534.dll", CallingConvention = CallingConvention.StdCall)]
    static extern int PassThruReadMsgs(int chId, IntPtr pMsg, ref int numMsgs, int timeout);

    static IntPtr AllocMsg(int proto, int txFlags, byte[] data) {
        IntPtr p = Marshal.AllocHGlobal(4152);
        for (int i = 0; i < 4152; i++) Marshal.WriteByte(p, i, 0);
        Marshal.WriteInt32(p, 0, proto);
        Marshal.WriteInt32(p, 8, txFlags);
        Marshal.WriteInt32(p, 16, data.Length);
        Marshal.WriteInt32(p, 20, data.Length);
        Marshal.Copy(data, 0, new IntPtr(p.ToInt64() + 24), data.Length);
        return p;
    }

    static int Main() {
        Console.WriteLine("=== TestROTPJ2534 (32-bit SAE J2534-1 Smoke Test) ===");
        int devId;
        int rc = PassThruOpen(IntPtr.Zero, out devId);
        Console.WriteLine("PassThruOpen -> rc=" + rc + " devId=" + devId);
        if (rc != 0) return 1;

        var fw = new StringBuilder(80);
        var dll = new StringBuilder(80);
        var api = new StringBuilder(80);
        PassThruReadVersion(devId, fw, dll, api);
        Console.WriteLine("Version -> FW=" + fw + " | DLL=" + dll + " | API=" + api);

        int vbattMv;
        rc = PassThruIoctl(devId, 0x03, IntPtr.Zero, out vbattMv);
        Console.WriteLine("READ_VBATT -> rc=" + rc + " vbatt=" + (vbattMv / 1000.0).ToString("F2") + "V");

        int chId;
        rc = PassThruConnect(devId, 6, 0, 500000, out chId);
        Console.WriteLine("PassThruConnect(ISO15765) -> rc=" + rc + " chId=" + chId);
        if (rc != 0) { PassThruClose(devId); return 2; }

        IntPtr m = AllocMsg(6, 0, new byte[] { 0xFF, 0xFF, 0xFF, 0xFF });
        IntPtr p = AllocMsg(6, 0, new byte[] { 0x00, 0x00, 0x07, 0xE8 });
        IntPtr f = AllocMsg(6, 0, new byte[] { 0x00, 0x00, 0x07, 0xE0 });
        int fId;
        rc = PassThruStartMsgFilter(chId, 3, m, p, f, out fId);
        Console.WriteLine("PassThruStartMsgFilter -> rc=" + rc + " filterId=" + fId);

        IntPtr tx = AllocMsg(6, 0x40, new byte[] { 0x00, 0x00, 0x07, 0xE0, 0x1A, 0x80 });
        int nTx = 1;
        rc = PassThruWriteMsgs(chId, tx, ref nTx, 1500);
        Console.WriteLine("PassThruWriteMsgs(0x1A 0x80) -> rc=" + rc + " sent=" + nTx);

        IntPtr rx = Marshal.AllocHGlobal(4152 * 4);
        int nRx = 4;
        rc = PassThruReadMsgs(chId, rx, ref nRx, 1500);
        Console.WriteLine("PassThruReadMsgs -> rc=" + rc + " count=" + nRx);
        for (int i = 0; i < nRx; i++) {
            IntPtr cur = new IntPtr(rx.ToInt64() + i * 4152);
            int sz = Marshal.ReadInt32(cur, 16);
            if (sz > 0 && sz <= 4128) {
                byte[] b = new byte[sz];
                Marshal.Copy(new IntPtr(cur.ToInt64() + 24), b, 0, sz);
                StringBuilder sb = new StringBuilder();
                for (int k = 6; k < b.Length; k++) {
                    sb.Append(b[k] >= 32 && b[k] <= 126 ? (char)b[k] : '.');
                }
                Console.WriteLine("  RX[" + i + "] len=" + sz + " ascii=" + sb);
            }
        }

        PassThruDisconnect(chId);
        PassThruClose(devId);
        Console.WriteLine("=== SMOKE TEST PASS ===");
        return (rc == 0 && nRx > 0) ? 0 : 3;
    }
}
