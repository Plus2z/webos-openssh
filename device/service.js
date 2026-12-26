var exec = IMPORTS.require("child_process").exec;
var APPID = "@@APPID@@";
var ALLOWED_ACTIONS = { "start": true, "stop": true, "status": true };

function runBootstrap(action, future) {
    if (!ALLOWED_ACTIONS[action]) {
        future.result = {
            returnValue: false,
            ok: false,
            errorText: "Unsupported action"
        };
        return;
    }
    var uid = (process.getuid ? process.getuid() : -1);
    var cmd;
    if (uid !== 0) {
        // Inside the webOS service jail, /media/cryptofs/apps/usr/palm/applications/
        // is not mounted, while /media/internal is mounted read-write.
        if (action === "start" || action === "stop") {
            cmd = "echo " + action + " > /media/internal/.openssh-cmd 2>/dev/null; " +
                  "i=0; while [ $i -lt 7 ]; do " +
                  "  if [ ! -f /media/internal/.openssh-cmd ]; then break; fi; " +
                  "  sleep 1; i=$((i + 1)); " +
                  "done; " +
                  "sleep 1; " +
                  "cat /media/internal/openssh-status.txt 2>/dev/null";
        } else {
            cmd = "if [ -s /media/internal/openssh-status.txt ]; then " +
                  "  cat /media/internal/openssh-status.txt 2>/dev/null; " +
                  "else " +
                  "  echo status > /media/internal/.openssh-cmd 2>/dev/null; " +
                  "  i=0; while [ $i -lt 6 ]; do " +
                  "    if [ ! -f /media/internal/.openssh-cmd ]; then break; fi; " +
                  "    sleep 1; i=$((i + 1)); " +
                  "  done; " +
                  "  cat /media/internal/openssh-status.txt 2>/dev/null; " +
                  "fi";
        }
    } else {
        cmd = "for d in /media/cryptofs/apps/usr/palm/applications/" + APPID +
              " /usr/palm/applications/" + APPID +
              " /media/internal/usr/palm/applications/" + APPID + "; do " +
              "if [ -f \"$d/bootstrap.sh\" ]; then exec /bin/sh \"$d/bootstrap.sh\" " + action + " 2>&1; fi; " +
              "done; cat /media/internal/openssh-status.txt 2>/dev/null || { echo 'ERROR: bootstrap.sh not found'; exit 1; }";
    }
    exec(cmd, function (error, stdout, stderr) {
        future.result = {
            returnValue: true,
            ok: !error,
            uid: uid,
            output: String(stdout || "") + String(stderr || "")
        };
    });
}

var StartAssistant = function () {};
StartAssistant.prototype.run = function (future) { runBootstrap("start", future); };

var StopAssistant = function () {};
StopAssistant.prototype.run = function (future) { runBootstrap("stop", future); };

var StatusAssistant = function () {};
StatusAssistant.prototype.run = function (future) { runBootstrap("status", future); };
