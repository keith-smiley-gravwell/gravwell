// Writes windows.cfg for a new installation.  Deferred custom action; its
// CustomActionData is:
//   CONFIGDIR|LOG_LEVEL|BACKEND_TARGET|ENABLE_SYSMON|ENABLE_FORWARDED|ENABLE_FOLLOWER|TAG_NAME|FILE_FILTER|WATCHED_DIRECTORY|INGEST_SECRET
// The secret is last because it may contain the separator.

function CreateConfigFile() {
  var NUM_FIXED = 9, BT = "`";
  var params = String(Session.Property("CustomActionData"));
  var p = params.split("|");
  if (p.length < NUM_FIXED + 1) {
    throw new Error("malformed installer parameters");
  }
  var configDir = p[0], logLevel = p[1], backend = p[2], enableSysmon = p[3], enableForwarded = p[4],
    enableFollower = p[5], tagName = p[6], fileFilter = p[7], watchedDir = p[8];
  // everything after the fixed values, separators included
  var secret = p.slice(NUM_FIXED).join("|");

  var lines = [];
  function W(s) { lines.push(s === undefined ? "" : s); }

  W("[Global]");
  W("Ingest-Secret = " + BT + secret + BT);
  W("Connection-Timeout = 0");
  W("Insecure-Skip-TLS-Verify = true");
  W("#note that backslashes (\\) are an escape character and must be escaped themselves");
  W("Cleartext-Backend-Target=" + backend + " #example of adding a cleartext connection");
  W("#Cleartext-Backend-Target=127.1.0.1:4023 #example of adding another cleartext connection");
  W("#Encrypted-Backend-Target=127.1.1.1:4024 #example of adding an encrypted connection");
  W("#Ingest-Cache-Path=\"C:\\\\ProgramData\\\\gravwell\\\\windows\\\\windows.cache\"");
  W("#Max-Ingest-Cache=1024 #Number of MB to store, localcache will only store 1GB before stopping.  This is a safety net");
  W("Log-Level=" + logLevel);
  W("Max-Files-Watched=64");
  W();
  W("############# Windows Event Log channels #############");
  W("[EventChannel \"system\"]");
  W("\tTag-Name=windows");
  W("\tChannel=System");
  W();
  W("[EventChannel \"application\"]");
  W("\tTag-Name=windows");
  W("\tChannel=Application");
  W();
  W("[EventChannel \"security\"]");
  W("\tTag-Name=windows");
  W("\tChannel=Security");
  W();
  W("[EventChannel \"setup\"]");
  W("\tTag-Name=windows");
  W("\tChannel=Setup");
  W();
  if (enableForwarded == "Checked") {
    W("[EventChannel \"forwarded events\"]");
    W("\tTag-Name=windows");
    W("\tChannel=\"ForwardedEvents\"");
    W();
  }
  if (enableSysmon == "Checked") {
    W("[EventChannel \"sysmon\"]");
    W("\tTag-Name=sysmon");
    W("\tChannel=\"Microsoft-Windows-Sysmon/Operational\"");
    W();
  }
  W("############# File followers #############");
  if (enableFollower == "Checked") {
    W("[Follower \"installer\"]");
    W("\tBase-Directory = " + BT + watchedDir + BT);
    W("\tFile-Filter=" + BT + fileFilter + BT);
    W("\tTag-Name=" + BT + tagName + BT);
    W("\tAssume-Local-Timezone=true");
    W();
  } else {
    W("#[Follower \"cbs\"]");
    W("#\tBase-Directory=\"C:\\\\Windows\\\\Logs\\\\CBS\"");
    W("#\tFile-Filter=\"*.log\"");
    W("#\tTag-Name=cbs");
    W("#\tAssume-Local-Timezone=true");
    W();
  }
  W("############# ETW (Event Tracing for Windows) sessions #############");
  W("# ETW events are rendered as JSON.  Each section is one real-time ETW session.");
  W("#[ETW \"process\"]");
  W("#\tTag-Name=etw");
  W("#\tProvider=Microsoft-Windows-Kernel-Process");
  W("#\tLevel=information");
  W("#\tMatch-Any-Keyword=0x10 #WINEVENT_KEYWORD_PROCESS");
  W("#");
  W("#[ETW \"dns\"]");
  W("#\tTag-Name=etw-dns");
  W("#\tProvider=Microsoft-Windows-DNS-Client");
  W("#\tEvent-ID=3008");
  W("#");
  W("# Threat-Intelligence requires the ingester to run as an antimalware protected process");
  W("#[ETW \"threat-intel\"]");
  W("#\tTag-Name=etw-ti");
  W("#\tProvider=Microsoft-Windows-Threat-Intelligence");
  W("#\tMatch-Any-Keyword=KERNEL_THREATINT_KEYWORD_ALLOCVM_REMOTE");
  W("#\tMatch-Any-Keyword=KERNEL_THREATINT_KEYWORD_WRITEVM_REMOTE");

  var fso = new ActiveXObject("Scripting.FileSystemObject");
  var f = fso.CreateTextFile(configDir + "windows.cfg", true);
  for (var i = 0; i < lines.length; i++) {
    f.WriteLine(lines[i]);
  }
  f.Close();
  return 1;
}
