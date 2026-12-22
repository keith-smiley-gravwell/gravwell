// Immediate installer custom actions.  In-process script because these
// must read and set installer properties, which only in-process script can do.
// Each returns 1 (msiDoActionStatusSuccess) unless the install must stop; results are passed back in properties.

function trim(s) {
  return String(s).replace(/^\s+|\s+$/g, "");
}

// trims the property in place and returns it
function prop(name) {
  var v = trim(Session.Property(name));
  Session.Property(name) = v;
  return v;
}

function checked(name) {
  return Session.Property(name) == "Checked";
}

// CONFIG_ERROR is shown by InvalidConfigDialog; empty means the page is valid
function result(msg) {
  Session.Property("CONFIG_ERROR") = msg;
  return 1;
}

// The CONFIG_ properties belong to the dialogs.  One that differs from its authored
// default before they run came from the command line: fail and point at CONFIGFILE.
function RejectConfigProperties() {
  var defaults = {}, rec;
  var view = Session.Database.OpenView("SELECT `Property`, `Value` FROM `Property`");
  view.Execute();
  while ((rec = view.Fetch()) != null) {
    defaults[rec.StringData(1)] = rec.StringData(2);
  }
  view.Close();
  // lists every Secure property, including those with no default
  var names = defaults["SecureCustomProperties"].split(";");
  for (var i = 0; i < names.length; i++) {
    if (/^CONFIG_/.test(names[i]) && Session.Property(names[i]) != (defaults[names[i]] || "")) {
      var msg = Session.Installer.CreateRecord(1);
      msg.StringData(0) = names[i] + " cannot be set on the command line. Put the settings in a config file and pass CONFIGFILE=<absolute path>.";
      Session.Message(0x01000000, msg); // msiMessageTypeError
      return 3; // msiDoActionStatusFailure
    }
  }
  return 1;
}

function QueryPurgeProgramData() {
  var MB_YESNO = 4, MB_ICONQUESTION = 32, MB_DEFBUTTON2 = 256, IDYES = 6;
  var shell = new ActiveXObject("WScript.Shell");
  var response = shell.Popup(Session.Property("UninstallQuestion_Message"), 0,
    Session.Property("UninstallQuestion_Title"), MB_YESNO + MB_ICONQUESTION + MB_DEFBUTTON2);
  if (response == IDYES) {
    Session.Property("PURGE") = "1";
  }
  return 1;
}

// comma separated IP addresses or domain names with optional ports, empty is valid
function validTargets(list) {
  var reIP = /^(([0-9]|[1-9][0-9]|1[0-9]{2}|2[0-4][0-9]|25[0-5])\.){3}([0-9]|[1-9][0-9]|1[0-9]{2}|2[0-4][0-9]|25[0-5])(|:([0-9]|[1-9][0-9]{0,4}))$/;
  var reFQDN = /(?=^.{4,253}$)(^((?!-)[a-zA-Z0-9-]{0,62}[a-zA-Z0-9]\.)+[a-zA-Z]{2,63})(|:([0-9]|[1-9][0-9]{0,4}))$/;
  if (list == "") {
    return true;
  }
  var t = list.split(",");
  for (var i = 0; i < t.length; i++) {
    var v = trim(t[i]);
    if (!reIP.test(v) && !reFQDN.test(v)) {
      return false;
    }
  }
  return true;
}

// rejects the ASCII characters ingest.CheckTag rejects
function validTag(tag) {
  return tag.length > 0 && tag.length <= 4096 && /^[^\s"'`*$\\\[\]|{}();=<!>~%^&.:,\/]+$/.test(tag);
}

function Validate_CONNECTION() {
  var secret = prop("CONFIG_INGEST_SECRET");
  if (secret == "" || /["'`]/.test(secret)) {
    return result("The ingest secret must not be empty and cannot contain ` \" or '.");
  }
  var clear = prop("CONFIG_CLEARTEXT_BACKEND_TARGET"), enc = prop("CONFIG_ENCRYPTED_BACKEND_TARGET");
  if (clear == "" && enc == "") {
    return result("Enter at least one cleartext or encrypted backend target.");
  }
  if (!validTargets(clear) || !validTargets(enc)) {
    return result("Backend targets must be IP addresses or domain names with an optional port, separated by commas.");
  }
  if (!/^(0|([0-9]+(\.[0-9]+)?(ns|us|ms|s|m|h))+)$/.test(prop("CONFIG_CONNECTION_TIMEOUT"))) {
    return result("The connection timeout must be 0 (no timeout) or a duration such as 30s or 1m.");
  }
  if (checked("CONFIG_ENABLE_CACHE") && !/^[1-9][0-9]{0,6}$/.test(prop("CONFIG_MAX_INGEST_CACHE"))) {
    return result("The maximum cache size must be a whole number of megabytes greater than 0.");
  }
  return result("");
}

function Validate_EVENTS() {
  var channels = { SYSTEM: "System", APPLICATION: "Application", SECURITY: "Security", SETUP: "Setup", FORWARDED: "Forwarded Events", SYSMON: "Sysmon" };
  for (var ch in channels) {
    if (checked("CONFIG_ENABLE_" + ch) && !validTag(prop("CONFIG_" + ch + "_TAG_NAME"))) {
      return result("The " + channels[ch] + " tag name is empty or contains a character not allowed in tags.");
    }
  }
  return result("");
}

function Validate_FILES() {
  if (checked("CONFIG_ENABLE_FOLLOWER")) {
    // these are written between backticks and the installer data is | separated
    if (prop("CONFIG_WATCHED_DIRECTORY") == "" || /[`|]/.test(prop("CONFIG_WATCHED_DIRECTORY"))) {
      return result("Select the directory to watch.");
    }
    if (prop("CONFIG_FILE_FILTER") == "" || /[`|]/.test(prop("CONFIG_FILE_FILTER"))) {
      return result("The file filter must be a pattern such as *.log, use * to match all files.");
    }
    if (!validTag(prop("CONFIG_TAG_NAME"))) {
      return result("The file tag name is empty or contains a character not allowed in tags.");
    }
  }
  if (!/^[1-9][0-9]{0,5}$/.test(prop("CONFIG_MAX_FILES_WATCHED"))) {
    return result("The maximum number of open files must be a whole number greater than 0.");
  }
  return result("");
}

// splits a comma separated property into trimmed, non-empty values
function list(name) {
  var out = [], t = prop(name).split(",");
  for (var i = 0; i < t.length; i++) {
    var v = trim(t[i]);
    if (v != "") {
      out.push(v);
    }
  }
  return out;
}

function Validate_ETW() {
  if (!checked("CONFIG_ENABLE_ETW")) {
    return result("");
  }
  var providers = list("CONFIG_ETW_PROVIDERS");
  if (providers.length == 0) {
    return result("Enter at least one ETW provider name or GUID, or use Browse.");
  }
  for (var i = 0; i < providers.length; i++) {
    if (/["|]/.test(providers[i])) {
      return result("ETW provider names cannot contain \" or |.");
    }
  }
  if (!validTag(prop("CONFIG_ETW_TAG_NAME"))) {
    return result("The ETW tag name is empty or contains a character not allowed in tags.");
  }
  var keywords = list("CONFIG_ETW_KEYWORDS");
  for (var i = 0; i < keywords.length; i++) {
    var numeric = /^(0x[0-9a-fA-F]{1,16}|[0-9]+)$/.test(keywords[i]);
    if (!numeric && !/^[A-Za-z_][A-Za-z0-9_]*$/.test(keywords[i])) {
      return result("Keywords must be masks such as 0x10 or keyword names, separated by commas.");
    }
    if (!numeric && providers.length > 1) {
      return result("Keyword names can only be used with a single provider, use numeric masks instead.");
    }
  }
  if (prop("CONFIG_ETW_EVENT_IDS") != "" && !/^[0-9]+(-[0-9]+)?(\s*,\s*[0-9]+(-[0-9]+)?)*$/.test(prop("CONFIG_ETW_EVENT_IDS"))) {
    return result("Event IDs must be numbers or ranges such as 1, 5-9, separated by commas.");
  }
  return result("");
}

// Fills the ETWProviderBrowseDlg list box with the providers registered on this machine.
// Rows are temporary, so this runs once per installer session.
function List_ETW_PROVIDERS() {
  if (Session.Property("ETW_PROVIDERS_LISTED") == "1") {
    return 1;
  }
  var shell = new ActiveXObject("WScript.Shell");
  var fso = new ActiveXObject("Scripting.FileSystemObject");
  var tmp = fso.GetSpecialFolder(2).Path + "\\" + fso.GetTempName();
  // hidden window, wait for it to finish
  shell.Run("%ComSpec% /c logman.exe query providers > \"" + tmp + "\"", 0, true);
  if (!fso.FileExists(tmp)) {
    return 1;
  }
  var f = fso.OpenTextFile(tmp, 1);
  var text = f.AtEndOfStream ? "" : f.ReadAll();
  f.Close();
  fso.DeleteFile(tmp);

  var view = Session.Database.OpenView("SELECT * FROM `ListBox`");
  view.Execute();
  var lines = text.split(/\r?\n/), n = 0;
  for (var i = 0; i < lines.length; i++) {
    // "<provider name>   {GUID}"
    var m = /^(.*?)\s*(\{[0-9A-Fa-f-]{36}\})\s*$/.exec(lines[i]);
    if (m == null) {
      continue;
    }
    var name = trim(m[1]) != "" ? trim(m[1]) : m[2];
    var rec = Session.Installer.CreateRecord(4);
    rec.StringData(1) = "ETW_BROWSE_SELECTION";
    rec.IntegerData(2) = ++n;
    rec.StringData(3) = name;
    rec.StringData(4) = name;
    view.Modify(7, rec); // msiViewModifyInsertTemporary
  }
  view.Close();
  Session.Property("ETW_PROVIDERS_LISTED") = "1";
  return 1;
}

// appends the provider picked in ETWProviderBrowseDlg to CONFIG_ETW_PROVIDERS
function Add_ETW_PROVIDER() {
  var sel = trim(Session.Property("ETW_BROWSE_SELECTION"));
  if (sel == "") {
    return 1;
  }
  var providers = list("CONFIG_ETW_PROVIDERS");
  for (var i = 0; i < providers.length; i++) {
    if (providers[i].toLowerCase() == sel.toLowerCase()) {
      return 1;
    }
  }
  providers.push(sel);
  Session.Property("CONFIG_ETW_PROVIDERS") = providers.join(", ");
  return 1;
}

function Select_WATCHED_DIRECTORY() {
  var BIF_RETURNONLYFSDIRS = 1, BIF_NEWDIALOGSTYLE = 64;
  var shell = new ActiveXObject("Shell.Application");
  var folder = shell.BrowseForFolder(0, "Select Folder to watch", BIF_RETURNONLYFSDIRS + BIF_NEWDIALOGSTYLE, Session.Property("CONFIG_WATCHED_DIRECTORY"));
  if (folder != null) {
    Session.Property("CONFIG_WATCHED_DIRECTORY") = folder.Self.Path;
  }
  return 1;
}
