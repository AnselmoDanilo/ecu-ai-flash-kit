using System;
using System.IO;
using System.Net;
using System.Text;
using System.Threading;
using System.Runtime.InteropServices;
using System.Web.Script.Serialization;
using System.Collections.Generic;

namespace RotpJ2534 {
    public static class Bridge {
        private static readonly string ServerUrl = ResolveServerUrl();
        private static volatile string AuthToken = ResolveAuthToken();
        private static volatile string LastErr = "No error";
        // F-11: Full 31-bit random seed (eliminates 26.8s tick wrap-around collision on process restart)
        private static int SeqCounter = SeedSeqCounter();

        private static int SeedSeqCounter() {
            byte[] g = Guid.NewGuid().ToByteArray();
            int seed = BitConverter.ToInt32(g, 0) ^ BitConverter.ToInt32(g, 4) ^ System.Diagnostics.Process.GetCurrentProcess().Id;
            seed &= 0x7FFFFFFF;
            return seed < 1000 ? seed + 1000 : seed;
        }

        // Strict thread-safety lock: PCMflash calls PassThruIoctl(READ_VBATT / CLEAR)
        // concurrently from a UI thread while PassThruReadMsgs / PassThruWriteMsgs run!
        private static readonly object StateLock = new object();
        private static byte[] CcpBuf = null;
        private static int CcpPos = 0;
        private static readonly Queue<Dictionary<string, object>> LocalRxQueue = new Queue<Dictionary<string, object>>();

        static Bridge() {
            ServicePointManager.UseNagleAlgorithm = false;
            ServicePointManager.Expect100Continue = false;
            ServicePointManager.DefaultConnectionLimit = 32;
        }

        private static int AllocateSeqId() {
            int s = Interlocked.Increment(ref SeqCounter) & 0x7FFFFFFF;
            return s == 0 ? 1 : s;
        }

        private static string ResolveServerUrl() {
            try {
                string env = Environment.GetEnvironmentVariable("ROTP_HUB_URL");
                if (!string.IsNullOrWhiteSpace(env)) return env.EndsWith("/") ? env : env + "/";
                string dir = Path.GetDirectoryName(typeof(Bridge).Assembly.Location);
                if (!string.IsNullOrEmpty(dir)) {
                    string ini = Path.Combine(dir, "rotp_j2534.ini");
                    if (File.Exists(ini)) {
                        foreach (string rawLine in File.ReadAllLines(ini, Encoding.UTF8)) {
                            string line = rawLine.Trim();
                            if (line.StartsWith("http://") || line.StartsWith("https://")) {
                                return line.EndsWith("/") ? line : line + "/";
                            }
                        }
                    }
                }
            } catch { }
            return "http://127.0.0.1:9254/";
        }

        private static string ResolveAuthToken() {
            try {
                string env = Environment.GetEnvironmentVariable("ROTP_AUTH_TOKEN");
                if (!string.IsNullOrWhiteSpace(env)) return env.Trim();
                string dir = Path.GetDirectoryName(typeof(Bridge).Assembly.Location);
                if (!string.IsNullOrEmpty(dir)) {
                    string ini = Path.Combine(dir, "rotp_j2534.ini");
                    if (File.Exists(ini)) {
                        foreach (string rawLine in File.ReadAllLines(ini, Encoding.UTF8)) {
                            string line = rawLine.Trim();
                            if (line.StartsWith("token=", StringComparison.OrdinalIgnoreCase)) {
                                string t = line.Substring(6).Trim();
                                if (!string.IsNullOrEmpty(t)) return t;
                            }
                        }
                    }
                }
                // F-11: Fallback to Hub's local user-scoped IPC session token file (syncs even if PCMflash was already open)
                string localApp = Environment.GetFolderPath(Environment.SpecialFolder.LocalApplicationData);
                if (!string.IsNullOrEmpty(localApp)) {
                    string tokFile = Path.Combine(Path.Combine(localApp, "ROTP_J2534"), "session_token");
                    if (File.Exists(tokFile)) {
                        string t = File.ReadAllText(tokFile, Encoding.UTF8).Trim();
                        if (!string.IsNullOrEmpty(t)) return t;
                    }
                }
            } catch { }
            return "";
        }

        private static Dictionary<string, object> Post(object payload, int timeoutMs = 18000) {
            // Fresh serializer per call — JavaScriptSerializer is NOT thread-safe!
            var json = new JavaScriptSerializer() { MaxJsonLength = 16777216 };
            string body = json.Serialize(payload);
            byte[] bytes = Encoding.UTF8.GetBytes(body);
            for (int attempt = 0; attempt < 2; attempt++) {
                try {
                    HttpWebRequest req = (HttpWebRequest)WebRequest.Create(ServerUrl);
                    req.Method = "POST";
                    req.ContentType = "application/json";
                    string tok = AuthToken;
                    if (string.IsNullOrEmpty(tok)) {
                        tok = ResolveAuthToken();
                        AuthToken = tok;
                    }
                    if (!string.IsNullOrEmpty(tok)) {
                        req.Headers.Add("X-ROTP-Token", tok);
                    }
                    req.ContentLength = bytes.Length;
                    req.KeepAlive = true;
                    req.Timeout = Math.Max(18000, timeoutMs + 16000);
                    req.ReadWriteTimeout = req.Timeout;
                    req.Proxy = null;
                    using (Stream s = req.GetRequestStream()) {
                        s.Write(bytes, 0, bytes.Length);
                    }
                    using (HttpWebResponse resp = (HttpWebResponse)req.GetResponse())
                    using (StreamReader sr = new StreamReader(resp.GetResponseStream(), Encoding.UTF8)) {
                        string respStr = sr.ReadToEnd();
                        return json.Deserialize<Dictionary<string, object>>(respStr);
                    }
                } catch (WebException wex) {
                    var httpResp = wex.Response as HttpWebResponse;
                    if (attempt == 0 && httpResp != null && httpResp.StatusCode == HttpStatusCode.Unauthorized) {
                        // Hub may have restarted with a newly generated session token; refresh once and retry
                        AuthToken = ResolveAuthToken();
                        continue;
                    }
                    LastErr = "ROTP Hub IPC Error: " + wex.Message;
                    return null;
                } catch (Exception ex) {
                    LastErr = "ROTP Hub IPC Error: " + ex.Message;
                    return null;
                }
            }
            return null;
        }

        private static int GetInt(Dictionary<string, object> d, string key, int defVal) {
            if (d == null || !d.ContainsKey(key) || d[key] == null) return defVal;
            try { return Convert.ToInt32(d[key]); } catch { return defVal; }
        }

        private static long GetLong(Dictionary<string, object> d, string key, long defVal) {
            if (d == null || !d.ContainsKey(key) || d[key] == null) return defVal;
            try { return Convert.ToInt64(d[key]); } catch { return defVal; }
        }

        private static string GetStr(Dictionary<string, object> d, string key, string defVal) {
            if (d == null || !d.ContainsKey(key) || d[key] == null) return defVal;
            try { return Convert.ToString(d[key]) ?? defVal; } catch { return defVal; }
        }

        private static void ResetCcpCache() {
            lock (StateLock) {
                CcpBuf = null;
                CcpPos = 0;
                LocalRxQueue.Clear();
            }
        }

        private static void WriteAscii(IntPtr ptr, string text, int maxLen = 80) {
            if (ptr == IntPtr.Zero) return;
            byte[] b = Encoding.ASCII.GetBytes(text ?? "");
            int n = Math.Min(b.Length, maxLen - 1);
            if (n > 0) Marshal.Copy(b, 0, ptr, n);
            Marshal.WriteByte(ptr, n, 0);
        }

        private static byte[] ExtractMsgData(IntPtr pMsg) {
            if (pMsg == IntPtr.Zero) return new byte[0];
            int dataSize = Marshal.ReadInt32(pMsg, 16);
            if (dataSize <= 0 || dataSize > 4128) return new byte[0];
            byte[] buf = new byte[dataSize];
            Marshal.Copy(new IntPtr(pMsg.ToInt64() + 24), buf, 0, dataSize);
            return buf;
        }

        public static int PassThruOpen(IntPtr pName, IntPtr pDeviceID) {
            try {
                ResetCcpCache();
                var r = Post(new { op = "open" }, 18000);
                if (r == null) return 0x08;
                int st = GetInt(r, "status", 0x07);
                if (st == 0 && pDeviceID != IntPtr.Zero) {
                    Marshal.WriteInt32(pDeviceID, GetInt(r, "device_id", 1));
                }
                return st;
            } catch (Exception ex) {
                LastErr = "PassThruOpen err: " + ex.Message;
                return 0x07;
            }
        }

        public static int PassThruClose(int deviceID) {
            try {
                ResetCcpCache();
                var r = Post(new { op = "close", device_id = deviceID }, 8000);
                return r == null ? 0x00 : GetInt(r, "status", 0x00);
            } catch {
                return 0x00;
            }
        }

        public static int PassThruConnect(int deviceID, int protocolID, int flags, int baudRate, IntPtr pChannelID) {
            try {
                ResetCcpCache();
                var r = Post(new { op = "connect", device_id = deviceID, protocol = protocolID, flags = flags, baud = baudRate }, 18000);
                if (r == null) return 0x08;
                int st = GetInt(r, "status", 0x07);
                if (st == 0 && pChannelID != IntPtr.Zero) {
                    Marshal.WriteInt32(pChannelID, GetInt(r, "channel_id", protocolID));
                }
                return st;
            } catch (Exception ex) {
                LastErr = "PassThruConnect err: " + ex.Message;
                return 0x07;
            }
        }

        public static int PassThruDisconnect(int channelID) {
            try {
                ResetCcpCache();
                var r = Post(new { op = "disconnect", channel_id = channelID }, 8000);
                return r == null ? 0x00 : GetInt(r, "status", 0x00);
            } catch {
                return 0x00;
            }
        }

        public static int PassThruReadMsgs(int channelID, IntPtr pMsg, IntPtr pNumMsgs, int timeout) {
            try {
                if (pMsg == IntPtr.Zero || pNumMsgs == IntPtr.Zero) return 0x04;
                int maxMsgs = Marshal.ReadInt32(pNumMsgs);
                if (maxMsgs <= 0) return 0x00;

                // Thread-safe drain of local Turbo CCP queue (Channel 5 Raw CAN only - NB-11)
                List<Dictionary<string, object>> localBatch = null;
                if (channelID == 5) {
                    lock (StateLock) {
                        if (LocalRxQueue.Count > 0) {
                            int n = Math.Min(maxMsgs, LocalRxQueue.Count);
                            localBatch = new List<Dictionary<string, object>>(n);
                            for (int i = 0; i < n; i++) {
                                var item = LocalRxQueue.Dequeue();
                                if (item != null) localBatch.Add(item);
                            }
                        }
                    }
                }
                if (localBatch != null && localBatch.Count > 0) {
                    int written = 0;
                    for (int i = 0; i < localBatch.Count; i++) {
                        var m = localBatch[i];
                        byte[] data = m.ContainsKey("DataBytes") ? (m["DataBytes"] as byte[]) : null;
                        if (data == null || data.Length == 0) continue;
                        IntPtr cur = new IntPtr(pMsg.ToInt64() + written * 4152);
                        Marshal.WriteInt32(cur, 0, GetInt(m, "ProtocolID", 5));
                        Marshal.WriteInt32(cur, 4, 0);
                        Marshal.WriteInt32(cur, 8, 0);
                        Marshal.WriteInt32(cur, 12, unchecked((int)(DateTime.UtcNow.Ticks / 10)));
                        int len = Math.Min(data.Length, 4128);
                        Marshal.WriteInt32(cur, 16, len);
                        Marshal.WriteInt32(cur, 20, len);
                        Marshal.Copy(data, 0, new IntPtr(cur.ToInt64() + 24), len);
                        written++;
                    }
                    if (written > 0) {
                        Marshal.WriteInt32(pNumMsgs, written);
                        return 0x00;
                    }
                }

                var r = Post(new { op = "read_msgs", channel_id = channelID, max_msgs = maxMsgs, timeout = timeout }, Math.Max(timeout, 25000));
                if (r == null) {
                    Marshal.WriteInt32(pNumMsgs, 0);
                    return 0x10;
                }
                int st = GetInt(r, "status", 0x10);
                var list = r.ContainsKey("msgs") ? (r["msgs"] as System.Collections.ArrayList) : null;
                if (list == null || list.Count == 0) {
                    Marshal.WriteInt32(pNumMsgs, 0);
                    return 0x10;
                }
                int count = 0;
                int limit = Math.Min(maxMsgs, list.Count);
                for (int i = 0; i < limit; i++) {
                    var m = list[i] as Dictionary<string, object>;
                    if (m == null) continue;
                    string b64 = GetStr(m, "DataB64", "");
                    byte[] data = string.IsNullOrEmpty(b64) ? new byte[0] : Convert.FromBase64String(b64);
                    IntPtr cur = new IntPtr(pMsg.ToInt64() + count * 4152);
                    Marshal.WriteInt32(cur, 0, GetInt(m, "ProtocolID", 6));
                    Marshal.WriteInt32(cur, 4, GetInt(m, "RxStatus", 0));
                    Marshal.WriteInt32(cur, 8, GetInt(m, "TxFlags", 0));
                    Marshal.WriteInt32(cur, 12, unchecked((int)GetLong(m, "Timestamp", 0)));
                    int len = Math.Min(data.Length, 4128);
                    Marshal.WriteInt32(cur, 16, len);
                    Marshal.WriteInt32(cur, 20, len);
                    if (len > 0) {
                        Marshal.Copy(data, 0, new IntPtr(cur.ToInt64() + 24), len);
                    }
                    count++;
                }
                Marshal.WriteInt32(pNumMsgs, count);
                return count == 0 ? 0x10 : st;
            } catch (Exception ex) {
                LastErr = "PassThruReadMsgs err: " + ex.Message;
                try { if (pNumMsgs != IntPtr.Zero) Marshal.WriteInt32(pNumMsgs, 0); } catch { }
                return 0x10;
            }
        }

        public static int PassThruWriteMsgs(int channelID, IntPtr pMsg, IntPtr pNumMsgs, int timeout) {
            try {
                if (pMsg == IntPtr.Zero || pNumMsgs == IntPtr.Zero) return 0x04;
                int numMsgs = Marshal.ReadInt32(pNumMsgs);

                // Fast-path for Bosch CCP UPLOAD (0x6A0 -> 04 <ctr> <size> 00 00 00 00 00)
                if (numMsgs == 1) {
                    IntPtr cur0 = pMsg;
                    int proto0 = Marshal.ReadInt32(cur0, 0);
                    byte[] d0 = ExtractMsgData(cur0);
                    if (d0.Length == 12 && d0[0] == 0x00 && d0[1] == 0x00 && d0[2] == 0x06 && d0[3] == 0xA0) {
                        byte cmd = d0[4];
                        byte ctr = d0[5];
                        byte reqSize = d0[6];
                        if (cmd == 0x04 && reqSize > 0 && reqSize <= 5) {
                            bool needFetch;
                            lock (StateLock) {
                                needFetch = (CcpBuf == null || (CcpPos + reqSize) > CcpBuf.Length);
                            }
                            if (needFetch) {
                                var cr = Post(new {
                                    op = "ccp_read_chunk",
                                    seq_id = AllocateSeqId(),
                                    channel_id = channelID,
                                    proto = proto0,
                                    ctr = (int)ctr,
                                    size = (int)reqSize,
                                    max_bytes = 2500
                                }, 35000);
                                if (cr == null || GetInt(cr, "status", 0x08) != 0) {
                                    Marshal.WriteInt32(pNumMsgs, 0);
                                    return 0x08;
                                }
                                string b64Chunk = GetStr(cr, "DataB64", "");
                                byte[] fetched = string.IsNullOrEmpty(b64Chunk) ? new byte[0] : Convert.FromBase64String(b64Chunk);
                                lock (StateLock) {
                                    CcpBuf = fetched;
                                    CcpPos = 0;
                                }
                            }
                            byte[] rxFrame = null;
                            lock (StateLock) {
                                if (CcpBuf != null && (CcpPos + reqSize) <= CcpBuf.Length) {
                                    rxFrame = new byte[12];
                                    rxFrame[0] = 0x00; rxFrame[1] = 0x00; rxFrame[2] = 0x06; rxFrame[3] = 0xA1;
                                    rxFrame[4] = 0xFF; rxFrame[5] = 0x00; rxFrame[6] = ctr;
                                    for (int k = 0; k < reqSize; k++) {
                                        rxFrame[7 + k] = CcpBuf[CcpPos + k];
                                    }
                                    CcpPos += reqSize;
                                    var msgDict = new Dictionary<string, object>();
                                    msgDict["ProtocolID"] = proto0;
                                    msgDict["DataBytes"] = rxFrame;
                                    LocalRxQueue.Enqueue(msgDict);
                                }
                            }
                            if (rxFrame != null) {
                                Marshal.WriteInt32(pNumMsgs, 1);
                                return 0x00;
                            }
                        } else {
                            ResetCcpCache();
                        }
                    }
                }

                var msgs = new List<object>();
                for (int i = 0; i < numMsgs; i++) {
                    IntPtr cur = new IntPtr(pMsg.ToInt64() + i * 4152);
                    int proto = Marshal.ReadInt32(cur, 0);
                    int txFlags = Marshal.ReadInt32(cur, 8);
                    byte[] data = ExtractMsgData(cur);
                    msgs.Add(new { ProtocolID = proto, TxFlags = txFlags, DataB64 = Convert.ToBase64String(data) });
                }
                var r = Post(new { op = "write_msgs", seq_id = AllocateSeqId(), channel_id = channelID, msgs = msgs, timeout = timeout }, Math.Max(timeout, 35000));
                if (r == null) {
                    Marshal.WriteInt32(pNumMsgs, 0);
                    return 0x08;
                }
                string err = GetStr(r, "error", null);
                if (err != null) LastErr = err;
                Marshal.WriteInt32(pNumMsgs, GetInt(r, "sent", 0));
                return GetInt(r, "status", 0x07);
            } catch (Exception ex) {
                LastErr = "PassThruWriteMsgs err: " + ex.Message;
                try { if (pNumMsgs != IntPtr.Zero) Marshal.WriteInt32(pNumMsgs, 0); } catch { }
                return 0x07;
            }
        }

        public static int PassThruStartPeriodicMsg(int channelID, IntPtr pMsg, IntPtr pMsgID, int timeInterval) {
            try {
                if (pMsgID != IntPtr.Zero) Marshal.WriteInt32(pMsgID, 1);
                return 0x00;
            } catch { return 0x00; }
        }

        public static int PassThruStopPeriodicMsg(int channelID, int msgID) {
            return 0x00;
        }

        public static int PassThruStartMsgFilter(int channelID, int filterType, IntPtr pMaskMsg, IntPtr pPatternMsg, IntPtr pFlowControlMsg, IntPtr pFilterID) {
            try {
                byte[] mask = ExtractMsgData(pMaskMsg);
                byte[] pat = ExtractMsgData(pPatternMsg);
                byte[] fc = ExtractMsgData(pFlowControlMsg);
                var r = Post(new {
                    op = "start_filter",
                    channel_id = channelID,
                    filter_type = filterType,
                    mask = Convert.ToBase64String(mask),
                    pattern = Convert.ToBase64String(pat),
                    flow_control = Convert.ToBase64String(fc)
                }, 18000);
                if (r == null) return 0x08;
                if (pFilterID != IntPtr.Zero && r.ContainsKey("filter_id")) {
                    Marshal.WriteInt32(pFilterID, GetInt(r, "filter_id", 1));
                }
                return GetInt(r, "status", 0x07);
            } catch (Exception ex) {
                LastErr = "PassThruStartMsgFilter err: " + ex.Message;
                return 0x07;
            }
        }

        public static int PassThruStopMsgFilter(int channelID, int filterID) {
            try {
                var r = Post(new { op = "stop_filter", channel_id = channelID, filter_id = filterID }, 8000);
                return r == null ? 0x00 : GetInt(r, "status", 0x00);
            } catch {
                return 0x00;
            }
        }

        public static int PassThruSetProgrammingVoltage(int deviceID, int pinNumber, int voltage) {
            return 0x00;
        }

        public static int PassThruReadVersion(int deviceID, IntPtr pFirmwareVersion, IntPtr pDllVersion, IntPtr pApiVersion) {
            try {
                var r = Post(new { op = "version", device_id = deviceID }, 10000);
                string fw = GetStr(r, "fw", "1.17.4877");
                string dll = GetStr(r, "dll", "1.11.0000 ROTP-Phone-MT");
                string api = GetStr(r, "api", "04.04");
                WriteAscii(pFirmwareVersion, fw);
                WriteAscii(pDllVersion, dll);
                WriteAscii(pApiVersion, api);
                return 0x00;
            } catch {
                return 0x00;
            }
        }

        public static int PassThruGetLastError(IntPtr pErrorDescription) {
            try {
                var r = Post(new { op = "last_error" }, 8000);
                string err = GetStr(r, "error", null);
                if (err != null) LastErr = err;
                WriteAscii(pErrorDescription, LastErr);
                return 0x00;
            } catch {
                return 0x00;
            }
        }

        public static int PassThruIoctl(int channelID, int ioctlID, IntPtr pInput, IntPtr pOutput) {
            try {
                if (ioctlID == 0x04 || ioctlID == 0x07 || ioctlID == 0x08) {
                    ResetCcpCache();
                }
                if (ioctlID == 0x03) {
                    var r = Post(new { op = "ioctl", channel_id = channelID, ioctl_id = ioctlID }, 10000);
                    int mv = GetInt(r, "vbatt_mv", 0);
                    if (pOutput != IntPtr.Zero) Marshal.WriteInt32(pOutput, mv);
                    return r == null ? 0x08 : 0x00;
                }
                if (ioctlID == 0x02 && pInput != IntPtr.Zero) {
                    int numParams = Marshal.ReadInt32(pInput, 0);
                    IntPtr cfgPtr = Marshal.ReadIntPtr(pInput, 4);
                    var cfgs = new List<object>();
                    if (cfgPtr != IntPtr.Zero && numParams > 0 && numParams < 64) {
                        for (int i = 0; i < numParams; i++) {
                            int p = Marshal.ReadInt32(cfgPtr, i * 8);
                            int v = Marshal.ReadInt32(cfgPtr, i * 8 + 4);
                            cfgs.Add(new { param = p, val = v });
                        }
                    }
                    Post(new { op = "ioctl", channel_id = channelID, ioctl_id = ioctlID, configs = cfgs }, 10000);
                    return 0x00;
                }
                Post(new { op = "ioctl", channel_id = channelID, ioctl_id = ioctlID }, 10000);
                return 0x00;
            } catch (Exception ex) {
                LastErr = "PassThruIoctl err: " + ex.Message;
                return 0x00;
            }
        }
    }
}
