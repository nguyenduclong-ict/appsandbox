#pragma once
#include <windows.h>

/* Folders of this PC and network shares (NAS) that appear as drives inside Windows VMs.
   All functions except network_drives_remove_host_access are for the UI thread. */

void network_drives_start(HWND notify, UINT message);
/* Compare the drives with the current VMs; call after any VM change. Returns at once. */
void network_drives_sync(void);
/* Handles a message from the web page. Returns FALSE if the action is not about network drives. */
BOOL network_drives_command(const wchar_t *action, const wchar_t *json);
/* Sends the list to the web page. Call when the message given to network_drives_start arrives. */
void network_drives_post(void);
void network_drives_stop(void);
/* For the uninstaller: undo all accounts, permissions, shares and firewall rules on this PC. */
void network_drives_remove_host_access(void);
