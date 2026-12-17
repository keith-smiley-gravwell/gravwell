// Writes windows.cfg for a new installation.  Deferred custom action; its
// CustomActionData is the | separated values named in FIELDS, in that order,
// then the ingest secret.  The secret is last because it may contain the separator.

var FIELDS = ["configDir", "logLevel", "cleartext", "encrypted", "skipTLS", "timeout", "cache", "maxCache", "maxFiles",
  "system", "systemTag", "application", "applicationTag", "security", "securityTag",
  "setup", "setupTag", "forwarded", "forwardedTag", "sysmon", "sysmonTag",
  "follower", "watchedDir", "fileFilter", "fileTag", "localTZ",
  "etw", "etwProviders", "etwTag", "etwLevel", "etwKeywords", "etwEventIDs"];

function CreateConfigFile() {
  var BT = "`";
  var p = String(Session.Property("CustomActionData")).split("|");
  if (p.length < FIELDS.length + 1) {
    throw new Error("malformed installer parameters");
  }
  var c = {};
  for (var i = 0; i < FIELDS.length; i++) {
    c[FIELDS[i]] = p[i];
  }
  // everything after the fixed values, separators included
  var secret = p.slice(FIELDS.length).join("|");
  function on(name) { return c[name] == "Checked"; }

  var lines = [];
  function W(s) { lines.push(s === undefined ? "" : s); }
  // one line per comma separated value
  function each(key, list, quote) {
    var t = list.split(",");
    for (var i = 0; i < t.length; i++) {
      var v = t[i].replace(/^\s+|\s+$/g, "");
      if (v != "") {
        W(key + "=" + quote + v + quote);
      }
    }
  }
  function channel(name, tag, ch) {
    W("[EventChannel \"" + name + "\"]");
    W("\tTag-Name=" + tag);
    W("\tChannel=\"" + ch + "\"");
    W();
  }

  W("[Global]");
  W("Ingest-Secret = " + BT + secret + BT);
  W("Connection-Timeout = " + c.timeout);
  W("Insecure-Skip-TLS-Verify = " + (on("skipTLS") ? "true" : "false"));
  W("#note that backslashes (\\) are an escape character and must be escaped themselves");
  each("Cleartext-Backend-Target", c.cleartext, "");
  each("Encrypted-Backend-Target", c.encrypted, "");
  if (on("cache")) {
    W("Ingest-Cache-Path=" + BT + c.configDir + "windows.cache" + BT);
    W("Max-Ingest-Cache=" + c.maxCache + " #Number of MB to store");
  } else {
    W("#Ingest-Cache-Path=\"C:\\\\ProgramData\\\\gravwell\\\\windows\\\\windows.cache\"");
    W("#Max-Ingest-Cache=1024 #Number of MB to store");
  }
  W("Log-Level=" + c.logLevel);
  W("Max-Files-Watched=" + c.maxFiles);
  W();
  W("############# Windows Event Log channels #############");
  if (on("system")) { channel("system", c.systemTag, "System"); }
  if (on("application")) { channel("application", c.applicationTag, "Application"); }
  if (on("security")) { channel("security", c.securityTag, "Security"); }
  if (on("setup")) { channel("setup", c.setupTag, "Setup"); }
  if (on("forwarded")) { channel("forwarded events", c.forwardedTag, "ForwardedEvents"); }
  if (on("sysmon")) { channel("sysmon", c.sysmonTag, "Microsoft-Windows-Sysmon/Operational"); }
  W("############# File followers #############");
  if (on("follower")) {
    W("[Follower \"installer\"]");
    W("\tBase-Directory = " + BT + c.watchedDir + BT);
    W("\tFile-Filter=" + BT + c.fileFilter + BT);
    W("\tTag-Name=" + BT + c.fileTag + BT);
    W("\tAssume-Local-Timezone=" + (on("localTZ") ? "true" : "false"));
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
  if (on("etw")) {
    W("[ETW \"installer\"]");
    W("\tTag-Name=" + c.etwTag);
    each("\tProvider", c.etwProviders, "\"");
    W("\tLevel=" + c.etwLevel);
    each("\tMatch-Any-Keyword", c.etwKeywords, "");
    if (c.etwEventIDs != "") {
      W("\tEvent-ID=" + c.etwEventIDs);
    }
    W();
  }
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
  var f = fso.CreateTextFile(c.configDir + "windows.cfg", true);
  for (var i = 0; i < lines.length; i++) {
    f.WriteLine(lines[i]);
  }
  f.Close();
  return 1;
}
