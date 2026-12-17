// Offline ETL decoder. No trace session, symbol lookup, provider or capture API.
using System;
using System.Collections.Generic;
using System.Globalization;
using System.IO;
using System.Linq;
using System.Security.Cryptography;
using System.Text;
using System.Web.Script.Serialization;
using Microsoft.Diagnostics.Tracing;
using Microsoft.Diagnostics.Tracing.Parsers;

internal static class Reader
{
    static readonly JavaScriptSerializer Json = new JavaScriptSerializer { MaxJsonLength = Int32.MaxValue };
    static long emitted, all, unknown, fieldErrors;
    static StreamWriter output;

    static string Hash(string path)
    {
        using (var stream = File.OpenRead(path))
        using (var sha = SHA256.Create())
            return BitConverter.ToString(sha.ComputeHash(stream)).Replace("-", "").ToLowerInvariant();
    }

    // Copy values during callbacks: TraceEvent reuses its native event buffer.
    // raw_payload_hex is the parser-view payload. Thread/process FixupData may
    // rewrite fields; the unchanged ETL remains the authoritative original.
    static void Emit(TraceEvent e, bool unhandled)
    {
        var payload = new Dictionary<string, object>();
        foreach (string name in e.PayloadNames)
        {
            try
            {
                object value = e.PayloadByName(name);
                payload[name] = new { type = value == null ? null : value.GetType().FullName,
                    value = value == null ? null : Convert.ToString(value, CultureInfo.InvariantCulture) };
            }
            catch (Exception error)
            {
                fieldErrors++;
                payload[name] = new { error = error.GetType().FullName, message = error.Message };
            }
        }
        if (unhandled) unknown++;
        output.WriteLine(Json.Serialize(new { record_id = ++emitted, source = "etw",
            decoder = "TraceEvent-3.2.8", unhandled = unhandled,
            event_type = e.GetType().FullName, provider_guid = e.ProviderGuid.ToString(),
            event_id = (int)e.ID, task = (int)e.Task, opcode = (int)e.Opcode,
            version = (int)e.Version, event_name = e.EventName,
            qpc = e.TimeStampQPC.ToString(CultureInfo.InvariantCulture),
            utc = e.TimeStamp.ToUniversalTime().ToString("O"),
            pid = e.ProcessID, tid = e.ThreadID, processor = e.ProcessorNumber,
            payload = payload, raw_payload_hex = BitConverter.ToString(e.EventData()).Replace("-", "") }));
    }

    static int Main(string[] args)
    {
        if (args.Length != 3) { Console.Error.WriteLine("Reader.exe original.etl expected_sha256 NEW_output_directory"); return 2; }
        string input = Path.GetFullPath(args[0]);
        string digest = Hash(input);
        if (!String.Equals(digest, args[1], StringComparison.OrdinalIgnoreCase))
        { Console.Error.WriteLine("ETL hash mismatch; not decoded"); return 3; }
        string root = Path.GetFullPath(args[2]);
        if (Directory.Exists(root)) { Console.Error.WriteLine("Output must be new"); return 4; }
        Directory.CreateDirectory(root);
        var health = new Dictionary<string, object> { { "state", "started" }, { "etl_sha256", digest },
            { "coverage", "unvalidated" }, { "reader_assembly", typeof(TraceEvent).Assembly.FullName },
            { "tracking", "ThreadToProcess|FileNameToObject; derived parser names require independent verification" } };
        int result = 0;
        try
        {
            using (output = new StreamWriter(new FileStream(Path.Combine(root, "events.jsonl"), FileMode.CreateNew), new UTF8Encoding(false)))
            using (var source = new ETWTraceEventSource(input))
            {
                // Volume tracking is disabled. Library FileName getters can still
                // map paths: never treat them as verbatim kernel-path evidence.
                var kernel = new KernelTraceEventParser(source,
                    KernelTraceEventParser.ParserTrackingOptions.ThreadToProcess |
                    KernelTraceEventParser.ParserTrackingOptions.FileNameToObject);
                kernel.All += delegate(TraceEvent e) { Emit(e, false); };
                source.UnhandledEvents += delegate(TraceEvent e) { Emit(e, true); };
                source.AllEvents += delegate(TraceEvent e) { all++; };
                source.Process();
                health["events_lost"] = source.EventsLost;
                health["qpc_frequency"] = "Inspect EventTrace/Header PerfFreq payload; no private API access";
                health["state"] = "decoded_unvalidated";
            }
        }
        catch (Exception error)
        { health["state"] = "failed"; health["error"] = error.ToString(); result = 1; }
        health["emitted_records"] = emitted; health["source_callbacks"] = all;
        health["unhandled_records"] = unknown; health["field_errors"] = fieldErrors;
        health["etl_sha256_after"] = Hash(input);
        health["loaded_assemblies"] = AppDomain.CurrentDomain.GetAssemblies().Select(a => new {
            name = a.FullName, path = a.IsDynamic ? null : a.Location }).ToArray();
        File.WriteAllText(Path.Combine(root, "health.json"), Json.Serialize(health), new UTF8Encoding(false));
        return result;
    }
}
