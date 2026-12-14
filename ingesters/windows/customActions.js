// Immediate installer custom actions.  In-process script because these
// must read and set installer properties, which only in-process script can do.
// Each returns 1 (msiDoActionStatusSuccess); results are passed back in properties.

function trim(s) {
  return String(s).replace(/^\s+|\s+$/g, "");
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

function Validate_CONFIG_INGEST_SECRET() {
  var secret = trim(Session.Property("CONFIG_INGEST_SECRET"));
  Session.Property("CONFIG_INGEST_SECRET_VALID") = (secret.length > 0 && !/["'`]/.test(secret)) ? "1" : "0";
  return 1;
}

function Validate_CONFIG_CLEARTEXT_BACKEND_TARGET() {
  var target = trim(Session.Property("CONFIG_CLEARTEXT_BACKEND_TARGET"));
  var reIP = /^(([0-9]|[1-9][0-9]|1[0-9]{2}|2[0-4][0-9]|25[0-5])\.){3}([0-9]|[1-9][0-9]|1[0-9]{2}|2[0-4][0-9]|25[0-5])(|:([0-9]|[1-9][0-9]{0,3}))$/;
  var reFQDN = /(?=^.{4,253}$)(^((?!-)[a-zA-Z0-9-]{0,62}[a-zA-Z0-9]\.)+[a-zA-Z]{2,63})(|:([0-9]|[1-9][0-9]{0,3}))$/;
  Session.Property("CONFIG_CLEARTEXT_BACKEND_TARGET_VALID") = (target.length > 0 && (reIP.test(target) || reFQDN.test(target))) ? "1" : "0";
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

function Validate_CONFIG_WATCHER() {
  // the follower is optional, nothing to validate when it is disabled
  if (Session.Property("CONFIG_ENABLE_FOLLOWER") != "Checked") {
    Session.Property("CONFIG_WATCHER_VALID") = "1";
    return 1;
  }
  var valid = "1";
  var names = ["CONFIG_TAG_NAME", "CONFIG_FILE_FILTER", "CONFIG_WATCHED_DIRECTORY"];
  for (var i = 0; i < names.length; i++) {
    var v = trim(Session.Property(names[i]));
    if (v.length > 0) {
      Session.Property(names[i]) = v;
    } else {
      valid = "0";
    }
  }
  Session.Property("CONFIG_WATCHER_VALID") = valid;
  return 1;
}
