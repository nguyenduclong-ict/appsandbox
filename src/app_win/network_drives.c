/* See network_drives.h.
 *
 * A folder of this PC is published as a hidden SMB share. Each VM gets its own local account, which has
 * no other use, cannot sign in to Windows, and receives a new random password for every session. The
 * share, the folder's permissions and a firewall rule for the VM's address admit only that account.
 * The share and the rule exist only while the VM runs. A NAS share needs nothing on this PC.
 *
 * In the guest, drives are SMB global mappings, so that every user and elevated program sees them.
 * They are not persistent: the guest keeps no password, and the host connects them again after a start.
 *
 * One worker thread does all slow work. It compares what the lists below ask for with what exists. */

#include <winsock2.h>
#include <ws2tcpip.h>
#include <iphlpapi.h>
#include <windows.h>
#include <lm.h>
#include <aclapi.h>
#include <sddl.h>
#include <ntsecapi.h>
#include <bcrypt.h>
#include <wincrypt.h>
#define COBJMACROS
#pragma warning(push)
#pragma warning(disable: 4201)   /* nameless union in the Windows SDK */
#include <netfw.h>
#pragma warning(pop)
#include <shlwapi.h>
#include <shlobj.h>
#include <stdio.h>
#include <stdlib.h>
#include "network_drives.h"
#include "ui.h"
#include "asb_core.h"
#include "api_json.h"
#include "headless_ssh.h"
#include "hcs_vm.h"
#include "webview2_bridge.h"

#pragma comment(lib, "netapi32.lib")
#pragma comment(lib, "advapi32.lib")
#pragma comment(lib, "iphlpapi.lib")
#pragma comment(lib, "bcrypt.lib")
#pragma comment(lib, "crypt32.lib")
#pragma comment(lib, "oleaut32.lib")
#pragma comment(lib, "shlwapi.lib")
#pragma comment(lib, "ws2_32.lib")

#define MAX_DRIVES 128
#define MAX_VM_DRIVES 23
#define GUEST_TIMEOUT_MS 90000
#define RETRY_MS 15000
#define MAX_RETRIES 4
#define RULE_PREFIX L"App Sandbox network drives "

typedef enum { DRIVE_WAITING, DRIVE_CONNECTING, DRIVE_CONNECTED, DRIVE_FAILED, DRIVE_DISABLED } DriveState;

typedef struct {
    unsigned serial;
    UINT64 vm;
    wchar_t letter;
    BOOL nas, writable, removing, disabled;
    wchar_t path[MAX_PATH];
    wchar_t user[128];
    wchar_t secret[1024];        /* NAS password, encrypted for this Windows user (DPAPI), base64 */
    DriveState state;
    wchar_t error[300];
} Drive;

typedef struct {
    UINT64 vm;
    BOOL seen, running, ready, dirty;
    int retries;
    wchar_t password[48];        /* of the VM's account; empty until this process sets one */
    AsbHeadlessTarget target;
} VmState;

static SRWLOCK g_lock = SRWLOCK_INIT;
static Drive g_drives[MAX_DRIVES];
static int g_drive_count;
static VmState g_vms[ASB_MAX_VMS];
static int g_vm_count;
static unsigned g_serial;
static BOOL g_config_bad;
static HWND g_notify;
static UINT g_message;
static HANDLE g_wake, g_thread;
static volatile LONG g_stop;

static const wchar_t *check_folder(wchar_t path[MAX_PATH]);
static const wchar_t *check_share(wchar_t *path);

static const wchar_t *const g_state_names[] = { L"waiting", L"connecting", L"connected", L"failed", L"disabled" };

static BOOL drive_active(const Drive *d) { return !d->removing && !d->disabled; }

/* ---- Saved list ---- */

static void config_path(wchar_t *out, size_t capacity)
{
    wchar_t base[MAX_PATH];
    if (!GetEnvironmentVariableW(L"ProgramData", base, MAX_PATH)) wcscpy_s(base, MAX_PATH, L"C:\\ProgramData");
    swprintf_s(out, capacity, L"%s\\AppSandbox\\network-drives.json", base);
}

static BOOL protect_secret(const wchar_t *plain, wchar_t *out, DWORD capacity)
{
    DATA_BLOB in = { (DWORD)((wcslen(plain) + 1) * sizeof(wchar_t)), (BYTE *)plain }, data = {0};
    if (!CryptProtectData(&in, L"App Sandbox network drive", NULL, NULL, NULL, CRYPTPROTECT_UI_FORBIDDEN, &data)) return FALSE;
    BOOL ok = CryptBinaryToStringW(data.pbData, data.cbData, CRYPT_STRING_BASE64 | CRYPT_STRING_NOCRLF, out, &capacity);
    LocalFree(data.pbData);
    return ok;
}

static BOOL unprotect_secret(const wchar_t *text, wchar_t *out, size_t capacity)
{
    BYTE bytes[1024];
    DWORD size = sizeof(bytes);
    DATA_BLOB data = {0};
    if (!CryptStringToBinaryW(text, 0, CRYPT_STRING_BASE64, bytes, &size, NULL, NULL)) return FALSE;
    DATA_BLOB in = { size, bytes };
    if (!CryptUnprotectData(&in, NULL, NULL, NULL, NULL, CRYPTPROTECT_UI_FORBIDDEN, &data)) return FALSE;
    BOOL ok = data.cbData >= sizeof(wchar_t) && data.cbData <= capacity * sizeof(wchar_t);
    if (ok) {
        memcpy(out, data.pbData, data.cbData);
        out[data.cbData / sizeof(wchar_t) - 1] = 0;
    }
    SecureZeroMemory(data.pbData, data.cbData);
    LocalFree(data.pbData);
    return ok;
}

static void load_config(void)
{
    wchar_t path[MAX_PATH];
    config_path(path, MAX_PATH);
    g_drive_count = 0;
    g_config_bad = FALSE;
    FILE *file = NULL;
    if (_wfopen_s(&file, path, L"rb") || !file) {
        g_config_bad = GetFileAttributesW(path) != INVALID_FILE_ATTRIBUTES;
        return;
    }
    char *bytes = calloc(1, 512 * 1024);
    size_t size = bytes ? fread(bytes, 1, 512 * 1024 - 1, file) : 0;
    fclose(file);
    wchar_t *text = size ? api_json_wide(bytes) : NULL;
    ApiJsonToken *tokens = malloc(ASB_API_JSON_TOKENS * sizeof(*tokens));
    ApiJson json;
    int list = -1;
    if (text && tokens && api_json_parse(&json, text, tokens, ASB_API_JSON_TOKENS)) list = api_json_field(&json, 0, L"drives");
    if (list < 0 || tokens[list].type != API_JSON_ARRAY) g_config_bad = TRUE;
    else for (int i = list + 1; i < tokens[list].next && g_drive_count < MAX_DRIVES; i = tokens[i].next) {
        Drive *d = &g_drives[g_drive_count];
        wchar_t id[ASB_VM_ID_TEXT_SIZE], letter[4], kind[16];
        memset(d, 0, sizeof(*d));
        if (!api_json_string(&json, api_json_field(&json, i, L"vmId"), id, ARRAYSIZE(id)) ||
            !api_json_string(&json, api_json_field(&json, i, L"letter"), letter, ARRAYSIZE(letter)) ||
            !api_json_string(&json, api_json_field(&json, i, L"kind"), kind, ARRAYSIZE(kind)) ||
            !api_json_string(&json, api_json_field(&json, i, L"path"), d->path, ARRAYSIZE(d->path)) ||
            !(d->vm = asb_vm_id_parse_w(id)) || letter[0] < L'D' || letter[0] > L'Z') { g_config_bad = TRUE; continue; }
        d->letter = letter[0];
        d->nas = !wcscmp(kind, L"nas");
        int flag = 0;
        if (api_json_bool(&json, api_json_field(&json, i, L"writable"), &flag)) d->writable = flag;
        if (api_json_bool(&json, api_json_field(&json, i, L"removing"), &flag)) d->removing = flag;
        if (api_json_bool(&json, api_json_field(&json, i, L"disabled"), &flag)) d->disabled = flag;
        if (d->disabled) d->state = DRIVE_DISABLED;
        if (d->nas) {
            api_json_string(&json, api_json_field(&json, i, L"user"), d->user, ARRAYSIZE(d->user));
            api_json_string(&json, api_json_field(&json, i, L"secret"), d->secret, ARRAYSIZE(d->secret));
        }
        /* Programs without administrator rights can write to this folder, so trust the file no more than the web page. */
        wchar_t checked[MAX_PATH];
        wcscpy_s(checked, MAX_PATH, d->path);
        const wchar_t *error = d->nas ? check_share(checked) : check_folder(checked);
        if (!d->removing && (error ? d->nas || GetFileAttributesW(d->path) != INVALID_FILE_ATTRIBUTES : _wcsicmp(checked, d->path) != 0)) {
            ui_log(L"Network drives: %c: (%s) is ignored. %s", d->letter, d->path, error ? error : L"The folder now leads elsewhere.");
            continue;
        }
        d->serial = ++g_serial;
        ++g_drive_count;
    }
    if (g_config_bad) ui_log(L"Network drives: %s could not be read completely; it will not be changed.", path);
    free(tokens);
    free(text);
    free(bytes);
}

/* Caller holds g_lock. Entries being removed stay in the file until their permissions are undone. */
static BOOL save_config(void)
{
    if (g_config_bad) return FALSE;
    size_t capacity = 256 * 1024;
    wchar_t *text = malloc(capacity * sizeof(wchar_t));
    if (!text) return FALSE;
    JsonBuilder jb;
    jb_init(&jb, text, capacity);
    jb_object_begin(&jb);
    jb_array_begin(&jb, L"drives");
    for (int i = 0; i < g_drive_count; ++i) {
        const Drive *d = &g_drives[i];
        wchar_t id[ASB_VM_ID_TEXT_SIZE], letter[2] = { d->letter, 0 };
        asb_vm_id_format_w(d->vm, id);
        if (i) jb_append(&jb, L",");
        jb_object_begin(&jb);
        jb_string(&jb, L"vmId", id);
        jb_string(&jb, L"letter", letter);
        jb_string(&jb, L"kind", d->nas ? L"nas" : L"folder");
        jb_string(&jb, L"path", d->path);
        jb_bool(&jb, L"writable", d->writable);
        jb_bool(&jb, L"removing", d->removing);
        jb_bool(&jb, L"disabled", d->disabled);
        if (d->nas) {
            jb_string(&jb, L"user", d->user);
            jb_string(&jb, L"secret", d->secret);
        }
        jb_object_end(&jb);
    }
    jb_array_end(&jb);
    jb_object_end(&jb);

    wchar_t path[MAX_PATH], temporary[MAX_PATH + 8];
    config_path(path, MAX_PATH);
    swprintf_s(temporary, ARRAYSIZE(temporary), L"%s.new", path);
    int size = WideCharToMultiByte(CP_UTF8, 0, text, -1, NULL, 0, NULL, NULL);
    char *bytes = size > 1 ? malloc(size) : NULL;
    FILE *file = NULL;
    BOOL ok = bytes && WideCharToMultiByte(CP_UTF8, 0, text, -1, bytes, size, NULL, NULL) &&
        !_wfopen_s(&file, temporary, L"wb") && file;
    if (ok) ok = fwrite(bytes, 1, size - 1, file) == (size_t)size - 1;
    if (file && fclose(file)) ok = FALSE;
    if (ok) ok = MoveFileExW(temporary, path, MOVEFILE_REPLACE_EXISTING | MOVEFILE_WRITE_THROUGH);
    if (!ok) ui_log(L"Network drives: the list could not be saved (%lu).", GetLastError());
    free(bytes);
    free(text);
    return ok;
}

/* ---- This PC: account, permissions, share, firewall ---- */

static void account_name(UINT64 vm, wchar_t out[21]) { swprintf_s(out, 21, L"asb%016llx", vm); }

/* Explorer shows this name in the guest, so it begins with the folder's name. The $ hides the share on the network. */
static void share_name(const Drive *d, wchar_t out[NNLEN + 1])
{
    wchar_t folder[41];
    wcsncpy_s(folder, ARRAYSIZE(folder), PathFindFileNameW(d->path), _TRUNCATE);
    for (wchar_t *c = folder; *c; ++c) if (*c < 32 || wcschr(L"\"/\\[]:|<>+=;,?*", *c)) *c = L'_';
    swprintf_s(out, NNLEN + 1, L"%s.asb%08x%c$", folder, (unsigned)d->vm, d->letter);
}

static BOOL new_password(wchar_t *out, size_t capacity)
{
    BYTE bytes[20];
    if (BCryptGenRandom(NULL, bytes, sizeof(bytes), BCRYPT_USE_SYSTEM_PREFERRED_RNG)) return FALSE;
    wcscpy_s(out, capacity, L"aZ9-");       /* satisfies password complexity rules */
    for (int i = 0; i < ARRAYSIZE(bytes); ++i) swprintf_s(out + 4 + i * 2, capacity - 4 - i * 2, L"%02x", bytes[i]);
    SecureZeroMemory(bytes, sizeof(bytes));
    return TRUE;
}

static PSID account_sid(UINT64 vm)
{
    wchar_t name[21], computer[MAX_COMPUTERNAME_LENGTH + 1], full[64], domain[256];
    DWORD length = ARRAYSIZE(computer), sid_size = SECURITY_MAX_SID_SIZE, domain_size = ARRAYSIZE(domain);
    SID_NAME_USE use;
    account_name(vm, name);
    if (!GetComputerNameW(computer, &length)) return NULL;
    swprintf_s(full, ARRAYSIZE(full), L"%s\\%s", computer, name);
    PSID sid = malloc(sid_size);
    if (sid && LookupAccountNameW(NULL, full, sid, &sid_size, domain, &domain_size, &use) && use == SidTypeUser) return sid;
    free(sid);
    return NULL;
}

static LSA_HANDLE open_policy(void)
{
    LSA_OBJECT_ATTRIBUTES attributes = {0};
    LSA_HANDLE policy = NULL;
    return LsaOpenPolicy(NULL, &attributes, POLICY_CREATE_ACCOUNT | POLICY_LOOKUP_NAMES, &policy) ? NULL : policy;
}

static DWORD prepare_account(UINT64 vm, wchar_t *password, PSID *sid)
{
    wchar_t name[21];
    DWORD flags = UF_SCRIPT | UF_NORMAL_ACCOUNT | UF_DONT_EXPIRE_PASSWD | UF_PASSWD_CANT_CHANGE;
    account_name(vm, name);
    USER_INFO_1 info = {0};
    info.usri1_name = name;
    info.usri1_password = password;
    info.usri1_priv = USER_PRIV_USER;
    info.usri1_comment = L"Used only by App Sandbox network drives";
    info.usri1_flags = flags;
    DWORD error = NetUserAdd(NULL, 1, (BYTE *)&info, NULL);
    if (error == NERR_UserExists) {
        USER_INFO_1003 secret = { password };
        USER_INFO_1008 enabled = { flags };
        error = NetUserSetInfo(NULL, name, 1003, (BYTE *)&secret, NULL);
        if (!error) error = NetUserSetInfo(NULL, name, 1008, (BYTE *)&enabled, NULL);
    }
    if (error) return error;
    *sid = account_sid(vm);
    if (!*sid) return ERROR_NONE_MAPPED;
    LSA_HANDLE policy = open_policy();
    if (!policy) return ERROR_ACCESS_DENIED;
    LSA_UNICODE_STRING rights[2];
    wchar_t *names[2] = { L"SeDenyInteractiveLogonRight", L"SeDenyRemoteInteractiveLogonRight" };
    for (int i = 0; i < 2; ++i) {
        rights[i].Buffer = names[i];
        rights[i].Length = (USHORT)(wcslen(names[i]) * sizeof(wchar_t));
        rights[i].MaximumLength = rights[i].Length + sizeof(wchar_t);
    }
    error = LsaNtStatusToWinError(LsaAddAccountRights(policy, *sid, rights, 2));
    LsaClose(policy);
    return error;
}

static void delete_account(UINT64 vm)
{
    wchar_t name[21];
    account_name(vm, name);
    PSID sid = account_sid(vm);
    if (!sid) return;
    LSA_HANDLE policy = open_policy();
    if (policy) {
        LsaRemoveAccountRights(policy, sid, TRUE, NULL, 0);
        LsaClose(policy);
    }
    free(sid);
    DWORD error = NetUserDel(NULL, name);
    if (error && error != NERR_UserNotFound) ui_log(L"Network drives: account %s could not be deleted (%lu).", name, error);
}

static DWORD folder_mask(BOOL writable)
{
    DWORD mask = FILE_GENERIC_READ | FILE_GENERIC_EXECUTE;
    return writable ? mask | FILE_GENERIC_WRITE | DELETE : mask;
}

/* Windows writes an inherited permission to every file below the folder, so skip it when it is there. */
static DWORD grant_folder(const wchar_t *path, PSID sid, BOOL writable)
{
    PACL acl = NULL, updated = NULL;
    PSECURITY_DESCRIPTOR descriptor = NULL;
    EXPLICIT_ACCESSW *entries = NULL, access = {0};
    ULONG count = 0;
    DWORD mask = folder_mask(writable);
    DWORD error = GetNamedSecurityInfoW(path, SE_FILE_OBJECT, DACL_SECURITY_INFORMATION, NULL, NULL, &acl, NULL, &descriptor);
    if (error) return error;
    if (!acl) goto done;                    /* no permissions on this file system (FAT, exFAT) */
    if (!GetExplicitEntriesFromAclW(acl, &count, &entries))
        for (ULONG i = 0; i < count; ++i)
            if (entries[i].Trustee.TrusteeForm == TRUSTEE_IS_SID && EqualSid((PSID)entries[i].Trustee.ptstrName, sid) &&
                entries[i].grfAccessMode == GRANT_ACCESS && entries[i].grfAccessPermissions == mask &&
                (entries[i].grfInheritance & SUB_CONTAINERS_AND_OBJECTS_INHERIT) == SUB_CONTAINERS_AND_OBJECTS_INHERIT) goto done;
    access.grfAccessPermissions = mask;
    access.grfAccessMode = SET_ACCESS;
    access.grfInheritance = SUB_CONTAINERS_AND_OBJECTS_INHERIT;
    access.Trustee.TrusteeForm = TRUSTEE_IS_SID;
    access.Trustee.TrusteeType = TRUSTEE_IS_USER;
    access.Trustee.ptstrName = (wchar_t *)sid;
    error = SetEntriesInAclW(1, &access, acl, &updated);
    if (!error) error = SetNamedSecurityInfoW((wchar_t *)path, SE_FILE_OBJECT, DACL_SECURITY_INFORMATION, NULL, NULL, updated, NULL);
done:
    LocalFree(entries);
    LocalFree(updated);
    LocalFree(descriptor);
    return error;
}

static DWORD revoke_folder(const wchar_t *path, PSID sid)
{
    PACL acl = NULL, updated = NULL;
    PSECURITY_DESCRIPTOR descriptor = NULL;
    EXPLICIT_ACCESSW access = {0};
    DWORD error = GetNamedSecurityInfoW(path, SE_FILE_OBJECT, DACL_SECURITY_INFORMATION, NULL, NULL, &acl, NULL, &descriptor);
    if (error == ERROR_FILE_NOT_FOUND || error == ERROR_PATH_NOT_FOUND) return 0;
    if (error || !acl) goto done;
    access.grfAccessMode = REVOKE_ACCESS;
    access.Trustee.TrusteeForm = TRUSTEE_IS_SID;
    access.Trustee.TrusteeType = TRUSTEE_IS_USER;
    access.Trustee.ptstrName = (wchar_t *)sid;
    error = SetEntriesInAclW(1, &access, acl, &updated);
    if (!error) error = SetNamedSecurityInfoW((wchar_t *)path, SE_FILE_OBJECT, DACL_SECURITY_INFORMATION, NULL, NULL, updated, NULL);
done:
    LocalFree(updated);
    LocalFree(descriptor);
    return error;
}

static void delete_share(const Drive *d)
{
    wchar_t name[NNLEN + 1];
    share_name(d, name);
    NetShareDel(NULL, name, 0);
}

static DWORD create_share(const Drive *d, PSID sid, BOOL fresh)
{
    wchar_t name[NNLEN + 1], *sid_text = NULL, sddl[256];
    SHARE_INFO_502 info = {0}, *existing = NULL;
    share_name(d, name);
    if (!NetShareGetInfo(NULL, name, 502, (BYTE **)&existing)) {
        BOOL same = !fresh && !_wcsicmp(existing->shi502_path, d->path);
        NetApiBufferFree(existing);
        if (same) return 0;
        NetShareDel(NULL, name, 0);
    }
    if (!ConvertSidToStringSidW(sid, &sid_text)) return GetLastError();
    swprintf_s(sddl, ARRAYSIZE(sddl), L"D:P(A;;0x%lx;;;%s)", folder_mask(d->writable), sid_text);
    LocalFree(sid_text);
    PSECURITY_DESCRIPTOR descriptor = NULL;
    if (!ConvertStringSecurityDescriptorToSecurityDescriptorW(sddl, SDDL_REVISION_1, &descriptor, NULL)) return GetLastError();
    info.shi502_netname = name;
    info.shi502_type = STYPE_DISKTREE;
    info.shi502_remark = L"App Sandbox network drive";
    info.shi502_max_uses = SHI_USES_UNLIMITED;
    info.shi502_path = (wchar_t *)d->path;
    info.shi502_security_descriptor = descriptor;
    DWORD error = NetShareAdd(NULL, 502, (BYTE *)&info, NULL);
    LocalFree(descriptor);
    return error;
}

/* Replaces the VM's firewall rule. Pass no address to only remove it. */
static HRESULT set_firewall(UINT64 vm, const wchar_t *guest, const wchar_t *host)
{
    wchar_t text[64];
    INetFwPolicy2 *policy = NULL;
    INetFwRules *rules = NULL;
    INetFwRule *rule = NULL;
    swprintf_s(text, ARRAYSIZE(text), RULE_PREFIX L"%016llx", vm);
    BSTR name = SysAllocString(text), group = SysAllocString(L"App Sandbox"), port = SysAllocString(L"445"),
        program = SysAllocString(L"System"), remote = SysAllocString(guest), local = SysAllocString(host);
    HRESULT hr = CoCreateInstance(&CLSID_NetFwPolicy2, NULL, CLSCTX_INPROC_SERVER, &IID_INetFwPolicy2, (void **)&policy);
    if (SUCCEEDED(hr)) hr = INetFwPolicy2_get_Rules(policy, &rules);
    if (SUCCEEDED(hr)) INetFwRules_Remove(rules, name);
    if (SUCCEEDED(hr) && guest) {
        hr = CoCreateInstance(&CLSID_NetFwRule, NULL, CLSCTX_INPROC_SERVER, &IID_INetFwRule, (void **)&rule);
        if (SUCCEEDED(hr)) hr = INetFwRule_put_Name(rule, name);
        if (SUCCEEDED(hr)) hr = INetFwRule_put_Grouping(rule, group);
        if (SUCCEEDED(hr)) hr = INetFwRule_put_ApplicationName(rule, program);
        if (SUCCEEDED(hr)) hr = INetFwRule_put_Protocol(rule, NET_FW_IP_PROTOCOL_TCP);
        if (SUCCEEDED(hr)) hr = INetFwRule_put_LocalPorts(rule, port);
        if (SUCCEEDED(hr)) hr = INetFwRule_put_LocalAddresses(rule, local);
        if (SUCCEEDED(hr)) hr = INetFwRule_put_RemoteAddresses(rule, remote);
        if (SUCCEEDED(hr)) hr = INetFwRule_put_Direction(rule, NET_FW_RULE_DIR_IN);
        if (SUCCEEDED(hr)) hr = INetFwRule_put_Profiles(rule, NET_FW_PROFILE2_ALL);
        if (SUCCEEDED(hr)) hr = INetFwRule_put_Action(rule, NET_FW_ACTION_ALLOW);
        if (SUCCEEDED(hr)) hr = INetFwRule_put_Enabled(rule, VARIANT_TRUE);
        if (SUCCEEDED(hr)) hr = INetFwRules_Add(rules, rule);
    }
    if (rule) INetFwRule_Release(rule);
    if (rules) INetFwRules_Release(rules);
    if (policy) INetFwPolicy2_Release(policy);
    SysFreeString(name); SysFreeString(group); SysFreeString(port);
    SysFreeString(program); SysFreeString(remote); SysFreeString(local);
    return hr;
}

/* This PC's address on the network it shares with the guest. */
static BOOL local_address_for(const char *guest, wchar_t *out, size_t capacity)
{
    SOCKADDR_INET target = {0}, source = {0};
    MIB_IPFORWARD_ROW2 route = {0};
    target.Ipv4.sin_family = AF_INET;
    if (inet_pton(AF_INET, guest, &target.Ipv4.sin_addr) != 1) return FALSE;
    const BYTE *b = (const BYTE *)&target.Ipv4.sin_addr;
    if (b[0] == 127 || (b[0] == 169 && b[1] == 254)) return FALSE;
    if (GetBestRoute2(NULL, 0, NULL, &target, 0, &route, &source)) return FALSE;
    if (route.NextHop.Ipv4.sin_addr.s_addr || source.Ipv4.sin_addr.s_addr == target.Ipv4.sin_addr.s_addr) return FALSE;
    return InetNtopW(AF_INET, &source.Ipv4.sin_addr, out, capacity) != NULL;
}

/* ---- Guest ---- */

/* Runs a script in the guest over SSH. The data goes through standard input, never into a command line
   or the script's text, because Windows can log both. Returns the output, which the caller frees. */
static char *guest_run(const AsbHeadlessTarget *target, const char *data, const char *script, DWORD *error)
{
    UINT64 id = 0;
    size_t data_size = strlen(data), script_size = strlen(script), used = 0, capacity = 64 * 1024;
    char *input = malloc(data_size + script_size + 2), *output = calloc(1, capacity);
    *error = input && output ? 0 : ERROR_NOT_ENOUGH_MEMORY;
    if (!*error) {
        memcpy(input, data, data_size);
        input[data_size] = '\n';
        memcpy(input + data_size + 1, script, script_size + 1);
        *error = asb_ssh_open_ex(target, L"powershell -NoProfile -NonInteractive -ExecutionPolicy Bypass -Command "
            L"\"$b=[Console]::In.ReadLine();iex ([Console]::In.ReadToEnd())\"", FALSE, &id);
    }
    if (!*error) *error = asb_ssh_write(target->id, id, (BYTE *)input, (DWORD)(data_size + 1 + script_size), TRUE);
    ULONGLONG deadline = GetTickCount64() + GUEST_TIMEOUT_MS;
    while (!*error) {
        AsbSshOutput part;
        *error = asb_ssh_read(target->id, id, 500, &part);
        if (*error) break;
        DWORD size = (DWORD)min(part.stdout_size, capacity - 1 - used);
        if (size) memcpy(output + used, part.stdout_bytes, size);
        used += size;
        BOOL finished = !part.running && !part.stdout_size && !part.stderr_size;
        DWORD exit_code = part.exit_code;
        asb_ssh_output_free(&part);
        if (finished) {
            if (exit_code == 255 && !used) *error = ERROR_CONNECTION_ABORTED;    /* ssh.exe itself failed */
            break;
        }
        if (g_stop) *error = ERROR_CANCELLED;
        else if (GetTickCount64() >= deadline) *error = ERROR_TIMEOUT;
    }
    if (id) asb_ssh_close(target->id, id);
    if (input) SecureZeroMemory(input, data_size);
    free(input);
    if (!*error) return output;
    free(output);
    return NULL;
}

static const char g_address_script[] =
    "Get-NetIPAddress -AddressFamily IPv4 | ForEach-Object { 'ASBIP|' + $_.IPAddress + '|' }\n";

/* New-SmbGlobalMapping does not work in an SSH session that signed in with a key, so call Windows directly. */
static const char g_drive_script[] =
    "$ErrorActionPreference = 'Stop'; $ProgressPreference = 'SilentlyContinue'\n"
    "$d = [Text.Encoding]::UTF8.GetString([Convert]::FromBase64String($b)) | ConvertFrom-Json\n"
    "Add-Type -Namespace Asb -Name Net -MemberDefinition '\n"
    "[StructLayout(LayoutKind.Sequential, CharSet = CharSet.Unicode)] public struct Resource { public int Scope, Type, Display, Usage; public string Local, Remote, Comment, Provider; }\n"
    "[DllImport(\"mpr.dll\", CharSet = CharSet.Unicode)] public static extern int WNetAddConnection2(ref Resource r, string password, string user, int flags);\n"
    "[DllImport(\"mpr.dll\", CharSet = CharSet.Unicode)] public static extern int WNetCancelConnection2(string name, int flags, bool force);'\n"
    "$global = 0x40000\n"
    "function Mapping($l) { Get-SmbGlobalMapping -ErrorAction SilentlyContinue | Where-Object { $_.LocalPath -eq ($l + ':') } }\n"
    "function Ours($m, $r) { $m.RemotePath -eq $r -or $m.RemotePath -match '\\.asb[0-9a-f]{8}[A-Z]\\$$' }\n"
    "function Fail($e) { throw ((New-Object ComponentModel.Win32Exception $e).Message + ' (error ' + $e + ')') }\n"
    "foreach ($x in $d.unmount) {\n"
    "  $m = Mapping $x.l\n"
    "  if ($m -and (Ours $m $x.r)) { [void][Asb.Net]::WNetCancelConnection2($x.l + ':', $global, $true) }\n"
    "}\n"
    "foreach ($x in $d.mount) {\n"
    "  $p = $x.l + ':'\n"
    "  try {\n"
    "    $m = Mapping $x.l\n"
    "    if ($m) {\n"
    "      if (-not (Ours $m $x.r)) { throw ($p + ' is already in use in the VM.') }\n"
    "      if ($m.RemotePath -eq $x.r -and -not $x.fresh -and (Test-Path ($p + '\\'))) { 'ASB|' + $x.l + '|ok|'; continue }\n"
    "      $e = [Asb.Net]::WNetCancelConnection2($p, $global, $true); if ($e) { Fail $e }\n"
    "    } elseif ((New-Object IO.DriveInfo $p).DriveType -ne 'NoRootDirectory') { throw ($p + ' is already in use in the VM.') }\n"
    "    $r = New-Object Asb.Net+Resource; $r.Type = 1; $r.Local = $p; $r.Remote = $x.r\n"
    "    $e = [Asb.Net]::WNetAddConnection2([ref]$r, $x.p, $x.u, $global); if ($e) { Fail $e }\n"
    "    if (-not (Test-Path ($p + '\\'))) { throw 'The share was connected, but its contents cannot be read.' }\n"
    "    'ASB|' + $x.l + '|ok|'\n"
    "  } catch {\n"
    "    'ASB|' + $x.l + '|' + [Convert]::ToBase64String([Text.Encoding]::UTF8.GetBytes($_.Exception.Message.Trim())) + '|'\n"
    "  }\n"
    "}\n";

/* ---- Worker ---- */

static void notify(void) { if (g_notify) PostMessageW(g_notify, g_message, 0, 0); }

static void set_result(const Drive *d, DriveState state, const wchar_t *error)
{
    AcquireSRWLockExclusive(&g_lock);
    for (int i = 0; i < g_drive_count; ++i) {
        if (g_drives[i].serial != d->serial) continue;
        g_drives[i].state = state;
        wcsncpy_s(g_drives[i].error, ARRAYSIZE(g_drives[i].error), error ? error : L"", _TRUNCATE);
    }
    ReleaseSRWLockExclusive(&g_lock);
    notify();
}

static void fail_system(const Drive *d, const wchar_t *step, DWORD code)
{
    wchar_t text[300], reason[200] = L"";
    HMODULE module = code >= NERR_BASE && code <= MAX_NERR ? GetModuleHandleW(L"netmsg.dll") : NULL;
    FormatMessageW(FORMAT_MESSAGE_FROM_SYSTEM | FORMAT_MESSAGE_IGNORE_INSERTS | (module ? FORMAT_MESSAGE_FROM_HMODULE : 0),
        module, code, 0, reason, ARRAYSIZE(reason), NULL);
    _snwprintf_s(text, ARRAYSIZE(text), _TRUNCATE, L"%s (error %lu). %s", step, code, reason);
    StrTrimW(text, L" \r\n");
    ui_log(L"Network drive %c: %s", d->letter, text);
    set_result(d, DRIVE_FAILED, text);
}

static void forget_drive(const Drive *d)
{
    AcquireSRWLockExclusive(&g_lock);
    for (int i = 0; i < g_drive_count; ++i) {
        if (g_drives[i].serial != d->serial) continue;
        memmove(&g_drives[i], &g_drives[i + 1], (g_drive_count - i - 1) * sizeof(Drive));
        --g_drive_count;
        break;
    }
    save_config();
    ReleaseSRWLockExclusive(&g_lock);
    notify();
}

/* Undoes what this PC allows for drives that were removed from the list. */
static void finish_removals(UINT64 vm, const Drive *drives, int count)
{
    BOOL folders_left = FALSE, had_folder = FALSE;
    PSID sid = account_sid(vm);
    for (int i = 0; i < count; ++i) {
        const Drive *d = &drives[i];
        if (!d->removing) {
            folders_left |= !d->nas;
            continue;
        }
        if (!d->nas) {
            had_folder = TRUE;
            delete_share(d);
            DWORD error = sid ? revoke_folder(d->path, sid) : 0;
            if (error) ui_log(L"Network drives: the permission on %s could not be removed (%lu).", d->path, error);
        }
        forget_drive(d);
    }
    free(sid);
    if (had_folder && !folders_left) {
        set_firewall(vm, NULL, NULL);
        delete_account(vm);
        AcquireSRWLockExclusive(&g_lock);
        for (int i = 0; i < g_vm_count; ++i)
            if (g_vms[i].vm == vm) SecureZeroMemory(g_vms[i].password, sizeof(g_vms[i].password));
        ReleaseSRWLockExclusive(&g_lock);
    }
}

static void remote_path(const Drive *d, const wchar_t *host, wchar_t *out, size_t capacity)
{
    wchar_t name[NNLEN + 1];
    if (d->nas) {
        wcscpy_s(out, capacity, d->path);
        return;
    }
    share_name(d, name);
    swprintf_s(out, capacity, L"\\\\%s\\%s", host, name);
}

/* Publishes the folders of one VM. Drives that fail are marked and skipped by the caller. */
static BOOL share_folders(VmState *vm, Drive *drives, int count, wchar_t *host, size_t host_capacity, BOOL *fresh)
{
    PSID sid = NULL;
    const wchar_t *step = NULL;
    wchar_t guest[46] = L"";
    DWORD error = 0;
    char *output = guest_run(&vm->target, "", g_address_script, &error);
    if (!output) step = L"The VM did not answer over SSH";
    else {
        for (char *line = strstr(output, "ASBIP|"); line && !guest[0]; line = strstr(line, "ASBIP|")) {
            char address[46] = {0};
            line += 6;
            if (sscanf_s(line, "%45[0-9.]", address, (unsigned)sizeof(address)) == 1 && local_address_for(address, host, host_capacity))
                MultiByteToWideChar(CP_ACP, 0, address, -1, guest, ARRAYSIZE(guest));
        }
        free(output);
        if (!guest[0]) { step = L"The VM and this PC share no network. Choose NAT or External in the VM's settings"; error = ERROR_NETWORK_UNREACHABLE; }
    }
    if (!step) {
        *fresh = !vm->password[0];
        if (*fresh && !new_password(vm->password, ARRAYSIZE(vm->password))) { step = L"No password could be created"; error = ERROR_GEN_FAILURE; }
        if (!step && *fresh) {
            error = prepare_account(vm->vm, vm->password, &sid);
            if (error) step = L"The account for this VM could not be created";
        }
        if (!step && !sid && !(sid = account_sid(vm->vm))) { step = L"The account for this VM is missing"; error = ERROR_NONE_MAPPED; }
    }
    if (!step) {
        HRESULT hr = set_firewall(vm->vm, guest, host);
        if (FAILED(hr)) { step = L"The firewall rule could not be created"; error = (DWORD)hr; }
    }
    /* Keep the password only if the account has it. */
    AcquireSRWLockExclusive(&g_lock);
    for (int i = 0; i < g_vm_count; ++i)
        if (g_vms[i].vm == vm->vm) {
            if (step) SecureZeroMemory(g_vms[i].password, sizeof(g_vms[i].password));
            else wcscpy_s(g_vms[i].password, ARRAYSIZE(g_vms[i].password), vm->password);
        }
    ReleaseSRWLockExclusive(&g_lock);
    for (int i = 0; i < count; ++i) {
        Drive *d = &drives[i];
        if (d->nas || !drive_active(d)) continue;
        const wchar_t *failed = step;
        DWORD code = error;
        if (!failed && (code = grant_folder(d->path, sid, d->writable))) failed = L"The folder's permissions could not be changed";
        if (!failed && (code = create_share(d, sid, *fresh))) failed = L"The folder could not be shared";
        if (failed) {
            d->state = DRIVE_FAILED;
            fail_system(d, failed, code);
        }
    }
    free(sid);
    return !step;
}

static char *encode(const wchar_t *text)
{
    int size = WideCharToMultiByte(CP_UTF8, 0, text, -1, NULL, 0, NULL, NULL);
    char *bytes = malloc(size), *out = NULL;
    DWORD length = 0;
    if (bytes && WideCharToMultiByte(CP_UTF8, 0, text, -1, bytes, size, NULL, NULL) &&
        CryptBinaryToStringA((BYTE *)bytes, size - 1, CRYPT_STRING_BASE64 | CRYPT_STRING_NOCRLF, NULL, &length) && (out = malloc(length)) != NULL &&
        !CryptBinaryToStringA((BYTE *)bytes, size - 1, CRYPT_STRING_BASE64 | CRYPT_STRING_NOCRLF, out, &length)) {
        free(out);
        out = NULL;
    }
    if (bytes) SecureZeroMemory(bytes, size);
    free(bytes);
    return out;
}

static void connect_drives(VmState *vm, Drive *drives, int count)
{
    wchar_t host[46] = L"", account[64], name[21], computer[MAX_COMPUTERNAME_LENGTH + 1] = L"";
    DWORD length = ARRAYSIZE(computer), error = 0;
    BOOL folders = FALSE, fresh = FALSE;
    for (int i = 0; i < count; ++i) {
        if (!drive_active(&drives[i])) continue;
        folders |= !drives[i].nas;
        if (drives[i].state != DRIVE_CONNECTED) set_result(&drives[i], DRIVE_CONNECTING, NULL);
        drives[i].state = DRIVE_CONNECTING;
    }
    if (folders) share_folders(vm, drives, count, host, ARRAYSIZE(host), &fresh);
    GetComputerNameW(computer, &length);
    account_name(vm->vm, name);
    swprintf_s(account, ARRAYSIZE(account), L"%s\\%s", computer, name);

    size_t capacity = 64 * 1024;
    wchar_t *text = malloc(capacity * sizeof(wchar_t));
    if (!text) return;
    JsonBuilder jb;
    jb_init(&jb, text, capacity);
    jb_object_begin(&jb);
    for (int mounting = 0; mounting <= 1; ++mounting) {
        BOOL first = TRUE;
        jb_array_begin(&jb, mounting ? L"mount" : L"unmount");
        for (int i = 0; i < count; ++i) {
            const Drive *d = &drives[i];
            wchar_t remote[MAX_PATH + NNLEN], letter[2] = { d->letter, 0 }, secret[256] = L"";
            if (drive_active(d) != mounting || d->state == DRIVE_FAILED && mounting) continue;
            if (d->nas && mounting && d->secret[0] && !unprotect_secret(d->secret, secret, ARRAYSIZE(secret))) {
                drives[i].state = DRIVE_FAILED;
                set_result(d, DRIVE_FAILED, L"The saved password cannot be read by this Windows user. Remove the drive and add it again.");
                continue;
            }
            remote_path(d, host, remote, ARRAYSIZE(remote));
            if (!first) jb_append(&jb, L",");
            first = FALSE;
            jb_object_begin(&jb);
            jb_string(&jb, L"l", letter);
            jb_string(&jb, L"r", remote);
            if (mounting) {
                jb_string(&jb, L"u", d->nas ? d->user : account);
                jb_string(&jb, L"p", d->nas ? secret : vm->password);
                jb_bool(&jb, L"fresh", !d->nas && fresh);
            }
            jb_object_end(&jb);
            SecureZeroMemory(secret, sizeof(secret));
        }
        jb_array_end(&jb);
    }
    jb_object_end(&jb);
    char *data = encode(text), *output = NULL;
    SecureZeroMemory(text, capacity * sizeof(wchar_t));
    free(text);
    if (data) {
        output = guest_run(&vm->target, data, g_drive_script, &error);
        SecureZeroMemory(data, strlen(data));
        free(data);
    } else error = ERROR_NOT_ENOUGH_MEMORY;

    for (int i = 0; i < count; ++i) {
        const Drive *d = &drives[i];
        if (!drive_active(d) || d->state == DRIVE_FAILED) continue;
        if (!output) {
            fail_system(d, L"The VM did not answer over SSH", error);
            continue;
        }
        char key[16];
        sprintf_s(key, sizeof(key), "ASB|%c|", (char)d->letter);
        char *result = strstr(output, key), *end = result ? strchr(result + strlen(key), '|') : NULL;
        if (!end) {
            set_result(d, DRIVE_FAILED, L"The VM did not report a result.");
            continue;
        }
        result += strlen(key);
        if (end - result == 2 && !strncmp(result, "ok", 2)) {
            if (d->state != DRIVE_CONNECTED) ui_log(L"Network drive %c: connected in \"%s\".", d->letter, vm->target.name);
            set_result(d, DRIVE_CONNECTED, NULL);
            continue;
        }
        BYTE bytes[1024];
        DWORD size = sizeof(bytes) - 1;
        wchar_t message[300] = L"The VM could not connect the drive.";
        if (CryptStringToBinaryA(result, (DWORD)(end - result), CRYPT_STRING_BASE64, bytes, &size, NULL, NULL)) {
            wchar_t wide[1024];
            bytes[size] = 0;
            if (MultiByteToWideChar(CP_UTF8, 0, (char *)bytes, -1, wide, ARRAYSIZE(wide))) wcsncpy_s(message, ARRAYSIZE(message), wide, _TRUNCATE);
        }
        ui_log(L"Network drive %c: in \"%s\": %s", d->letter, vm->target.name, message);
        set_result(d, DRIVE_FAILED, message);
    }
    free(output);
}

/* Removes the share and the rule while a VM is off. The account and the folder permissions stay:
   nobody knows its password, and changing permissions on a large folder is slow. */
static void withdraw(UINT64 vm, const Drive *drives, int count)
{
    for (int i = 0; i < count; ++i) if (!drives[i].nas) delete_share(&drives[i]);
    set_firewall(vm, NULL, NULL);
}

/* A disabled folder keeps its permissions, so that it can be enabled again quickly. Without a share the VM cannot use them. */
static void withdraw_disabled(UINT64 vm, const Drive *drives, int count)
{
    BOOL folders = FALSE, disabled = FALSE;
    for (int i = 0; i < count; ++i) {
        const Drive *d = &drives[i];
        folders |= !d->nas && drive_active(d);
        if (d->removing || !d->disabled) continue;
        if (!d->nas) {
            disabled = TRUE;
            delete_share(d);
        }
        if (d->state != DRIVE_DISABLED) set_result(d, DRIVE_DISABLED, NULL);
    }
    if (disabled && !folders) set_firewall(vm, NULL, NULL);
}

static DWORD WINAPI worker_thread(void *parameter)
{
    (void)parameter;
    CoInitializeEx(NULL, COINIT_MULTITHREADED);
    Drive *drives = malloc(MAX_DRIVES * sizeof(Drive));
    BOOL retry = FALSE;
    while (drives) {
        DWORD wait = WaitForSingleObject(g_wake, retry ? RETRY_MS : INFINITE);
        if (g_stop) break;
        if (wait == WAIT_TIMEOUT) {
            AcquireSRWLockExclusive(&g_lock);
            for (int i = 0; i < g_vm_count; ++i) {
                if (!g_vms[i].ready || g_vms[i].retries >= MAX_RETRIES) continue;
                for (int j = 0; j < g_drive_count; ++j)
                    if (g_drives[j].vm == g_vms[i].vm && g_drives[j].state == DRIVE_FAILED) g_vms[i].dirty = TRUE;
                if (g_vms[i].dirty) ++g_vms[i].retries;
            }
            ReleaseSRWLockExclusive(&g_lock);
        }
        for (;;) {
            VmState vm = {0};
            int count = 0;
            AcquireSRWLockExclusive(&g_lock);
            for (int i = 0; i < g_vm_count && !vm.vm; ++i) {
                if (!g_vms[i].dirty) continue;
                g_vms[i].dirty = FALSE;
                if (!g_vms[i].running) SecureZeroMemory(g_vms[i].password, sizeof(g_vms[i].password));
                vm = g_vms[i];
            }
            for (int i = 0; i < g_drive_count; ++i) if (g_drives[i].vm == vm.vm) drives[count++] = g_drives[i];
            ReleaseSRWLockExclusive(&g_lock);
            if (!vm.vm || g_stop) break;
            if (!vm.running) withdraw(vm.vm, drives, count);
            if (vm.ready) connect_drives(&vm, drives, count);
            else for (int i = 0; i < count; ++i) if (drive_active(&drives[i])) set_result(&drives[i], DRIVE_WAITING, NULL);
            withdraw_disabled(vm.vm, drives, count);
            finish_removals(vm.vm, drives, count);
            SecureZeroMemory(&vm, sizeof(vm));
        }
        retry = FALSE;
        AcquireSRWLockShared(&g_lock);
        for (int i = 0; i < g_vm_count; ++i)
            for (int j = 0; j < g_drive_count; ++j)
                retry |= g_drives[j].vm == g_vms[i].vm && g_drives[j].state == DRIVE_FAILED && g_vms[i].ready && g_vms[i].retries < MAX_RETRIES;
        ReleaseSRWLockShared(&g_lock);
    }
    free(drives);
    CoUninitialize();
    return 0;
}

/* ---- UI thread ---- */

void network_drives_start(HWND window, UINT message)
{
    if (g_thread) return;
    g_notify = window;
    g_message = message;
    AcquireSRWLockExclusive(&g_lock);
    load_config();
    ReleaseSRWLockExclusive(&g_lock);
    g_wake = CreateEventW(NULL, FALSE, FALSE, NULL);
    g_thread = g_wake ? CreateThread(NULL, 0, worker_thread, NULL, 0, NULL) : NULL;
    network_drives_sync();
    network_drives_post();
}

static BOOL supported_guest(const VmInstance *vm) { return !vm->is_template && !_wcsnicmp(vm->os_type, L"Windows", 7); }

void network_drives_sync(void)
{
    BOOL wake = FALSE;
    if (!g_thread) return;
    AcquireSRWLockExclusive(&g_lock);
    for (int i = 0; i < g_drive_count; ++i) {
        int j = 0;
        while (j < g_vm_count && g_vms[j].vm != g_drives[i].vm) ++j;
        if (j < g_vm_count) continue;
        if (g_vm_count == ARRAYSIZE(g_vms)) {       /* reuse the place of a VM that has no drives any more */
            for (j = 0; j < g_vm_count; ++j) {
                int k = 0;
                while (k < g_drive_count && g_drives[k].vm != g_vms[j].vm) ++k;
                if (k == g_drive_count) break;
            }
            if (j == g_vm_count) break;
        } else ++g_vm_count;
        memset(&g_vms[j], 0, sizeof(g_vms[j]));
        g_vms[j].vm = g_drives[i].vm;
        g_vms[j].dirty = wake = TRUE;
    }
    for (int i = 0; i < g_vm_count; ++i) {
        VmState *s = &g_vms[i];
        const VmInstance *vm = asb_find_vm_by_id(s->vm);
        BOOL running = vm && vm->running;
        BOOL ready = running && supported_guest(vm) && vm->install_complete && vm->agent_online && !vm->shutdown_requested &&
            vm->ssh_state == 2 && vm->ssh_key_deployed && vm->ssh_port && vm->admin_user[0];
        if (vm) s->seen = TRUE;
        else if (s->seen) {                         /* the VM was deleted */
            s->seen = FALSE;
            s->dirty = wake = TRUE;
            for (int j = 0; j < g_drive_count; ++j) if (g_drives[j].vm == s->vm) g_drives[j].removing = TRUE;
            save_config();
        }
        if (ready) {
            s->target.id = s->vm;
            s->target.runtime = vm->runtime_id;
            s->target.ssh_port = vm->ssh_port;
            wcscpy_s(s->target.name, ARRAYSIZE(s->target.name), vm->name);
            wcscpy_s(s->target.os_type, ARRAYSIZE(s->target.os_type), vm->os_type);
            wcscpy_s(s->target.user, ARRAYSIZE(s->target.user), vm->admin_user);
        }
        if (running != s->running || ready != s->ready) {
            s->dirty = wake = TRUE;
            s->retries = 0;
        }
        s->running = running;
        s->ready = ready;
    }
    ReleaseSRWLockExclusive(&g_lock);
    if (wake) SetEvent(g_wake);
}

void network_drives_post(void)
{
    size_t capacity = 256 * 1024;
    wchar_t *text = malloc(capacity * sizeof(wchar_t));
    if (!text) return;
    JsonBuilder jb;
    BOOL first = TRUE;
    jb_init(&jb, text, capacity);
    jb_object_begin(&jb);
    jb_string(&jb, L"type", L"networkDrives");
    jb_array_begin(&jb, L"drives");
    AcquireSRWLockShared(&g_lock);
    for (int i = 0; i < g_drive_count; ++i) {
        const Drive *d = &g_drives[i];
        wchar_t id[ASB_VM_ID_TEXT_SIZE], letter[2] = { d->letter, 0 };
        asb_vm_id_format_w(d->vm, id);
        if (!first) jb_append(&jb, L",");
        first = FALSE;
        jb_object_begin(&jb);
        jb_string(&jb, L"vmId", id);
        jb_string(&jb, L"letter", letter);
        jb_bool(&jb, L"nas", d->nas);
        jb_string(&jb, L"path", d->path);
        jb_bool(&jb, L"writable", d->writable);
        jb_bool(&jb, L"disabled", d->disabled);
        jb_string(&jb, L"state", d->removing ? L"removing" : g_state_names[d->state]);
        jb_string(&jb, L"error", d->error);
        jb_object_end(&jb);
    }
    ReleaseSRWLockShared(&g_lock);
    jb_array_end(&jb);
    jb_object_end(&jb);
    webview2_post(text);
    free(text);
}

static BOOL inside(const wchar_t *path, const wchar_t *folder)
{
    size_t length = wcslen(folder);
    while (length && folder[length - 1] == L'\\') --length;
    return length && !_wcsnicmp(path, folder, length) && (!path[length] || path[length] == L'\\');
}

/* Resolves the folder and refuses places that would give the VM control over this PC or other VMs. */
static const wchar_t *check_folder(wchar_t path[MAX_PATH])
{
    static const int roots[] = { CSIDL_WINDOWS, CSIDL_PROGRAM_FILES, CSIDL_PROGRAM_FILESX86, CSIDL_COMMON_APPDATA };
    wchar_t root[4] = { path[0], L':', L'\\', 0 }, real[MAX_PATH + 8], other[MAX_PATH];
    if (!path[0] || path[1] != L':' || path[2] != L'\\') return L"Choose a folder on this PC, for example D:\\Shared.";
    UINT type = GetDriveTypeW(root);
    if (type == DRIVE_REMOTE) return L"That folder is on the network. Choose \"Network share (NAS)\" and enter its \\\\server\\share path.";
    HANDLE folder = CreateFileW(path, FILE_READ_ATTRIBUTES, FILE_SHARE_READ | FILE_SHARE_WRITE | FILE_SHARE_DELETE, NULL,
        OPEN_EXISTING, FILE_FLAG_BACKUP_SEMANTICS, NULL);
    BY_HANDLE_FILE_INFORMATION info;
    BOOL ok = folder != INVALID_HANDLE_VALUE && GetFileInformationByHandle(folder, &info) &&
        (info.dwFileAttributes & FILE_ATTRIBUTE_DIRECTORY);
    DWORD length = ok ? GetFinalPathNameByHandleW(folder, real, ARRAYSIZE(real), FILE_NAME_NORMALIZED | VOLUME_NAME_DOS) : 0;
    if (folder != INVALID_HANDLE_VALUE) CloseHandle(folder);
    if (!ok) return L"That folder does not exist.";
    if (!length || length >= ARRAYSIZE(real) || wcsncmp(real, L"\\\\?\\", 4) || real[5] != L':') return L"That folder cannot be shared.";
    wcscpy_s(path, MAX_PATH, real + 4);
    for (int i = 0; i < ARRAYSIZE(roots); ++i)
        if (SUCCEEDED(SHGetFolderPathW(NULL, roots[i], NULL, 0, other)) && (inside(path, other) || inside(other, path)))
            return L"That folder contains Windows or program files. Choose another one.";
    if (SUCCEEDED(SHGetFolderPathW(NULL, CSIDL_PROFILE, NULL, 0, other)) && inside(other, path))
        return L"That folder contains your whole user profile. Choose a folder inside it.";
    for (int i = 0, count = asb_vm_count(); i < count; ++i) {
        asb_vm_disk_directory(asb_vm_get(i), other, MAX_PATH);
        if (other[0] && (inside(path, other) || inside(other, path)))
            return L"That folder contains VM disks, or is inside their folder. Choose another one.";
    }
    return NULL;
}

static const wchar_t *check_share(wchar_t *path)
{
    size_t length;
    for (wchar_t *c = path; *c; ++c) if (*c == L'/') *c = L'\\';
    for (length = wcslen(path); length > 2 && path[length - 1] == L'\\'; --length) path[length - 1] = 0;
    wchar_t *share = !wcsncmp(path, L"\\\\", 2) && path[2] && path[2] != L'\\' && path[2] != L'?' && path[2] != L'.' ? wcschr(path + 2, L'\\') : NULL;
    if (!share || !share[1] || share[1] == L'\\' || wcspbrk(path, L"\"<>|*?:")) return L"Enter the share as \\\\server\\share.";
    return NULL;
}

static const wchar_t *add_drive(UINT64 id, const wchar_t *json)
{
    Drive d = {0};
    wchar_t letter[4] = L"", kind[16] = L"", password[256] = L"";
    const VmInstance *vm = asb_find_vm_by_id(id);
    const wchar_t *error = NULL;
    if (!vm || !supported_guest(vm)) return L"Network drives need a Windows VM.";
    if (!vm->ssh_enabled || !vm->ssh_deploy_key) return L"Network drives need a VM that was created with SSH Server and the SSH key.";
    if (g_config_bad) return L"The saved list of network drives is damaged. See the log for its location.";
    json_get_string(json, L"kind", kind, ARRAYSIZE(kind));
    d.vm = id;
    d.nas = !wcscmp(kind, L"nas");
    if (!json_get_string(json, L"letter", letter, ARRAYSIZE(letter)) || letter[0] < L'D' || letter[0] > L'Z' || letter[1])
        return L"Choose a drive letter.";
    d.letter = letter[0];
    if (!json_get_string(json, L"path", d.path, ARRAYSIZE(d.path))) return L"The path is missing or too long.";
    StrTrimW(d.path, L" \"");
    if (d.nas) {
        error = check_share(d.path);
        if (error) return error;
        if (!json_get_string(json, L"user", d.user, ARRAYSIZE(d.user)) || !d.user[0]) return L"Enter the user name of the NAS.";
        if (!json_get_string(json, L"password", password, ARRAYSIZE(password))) return L"The password is too long.";
        BOOL ok = !password[0] || protect_secret(password, d.secret, ARRAYSIZE(d.secret));
        SecureZeroMemory(password, sizeof(password));
        if (!ok) return L"The password could not be stored.";
    } else {
        json_get_bool(json, L"writable", &d.writable);
        error = check_folder(d.path);
        if (error) return error;
    }
    AcquireSRWLockExclusive(&g_lock);
    int used = 0;
    for (int i = 0; i < g_drive_count && !error; ++i) {
        if (g_drives[i].vm != id) continue;
        ++used;
        if (g_drives[i].letter == d.letter) error = g_drives[i].removing ? L"That letter is still being freed. Try again in a moment." : L"That letter is already in the list.";
        else if (!_wcsicmp(g_drives[i].path, d.path)) error = L"That folder is already in the list.";
    }
    if (!error && (used >= MAX_VM_DRIVES || g_drive_count >= MAX_DRIVES)) error = L"There are too many network drives.";
    if (!error) {
        d.serial = ++g_serial;
        g_drives[g_drive_count++] = d;
        if (!save_config()) {
            --g_drive_count;
            error = L"The drive could not be saved.";
        }
    }
    ReleaseSRWLockExclusive(&g_lock);
    return error;
}

static void mark_dirty(UINT64 id)
{
    AcquireSRWLockExclusive(&g_lock);
    for (int i = 0; i < g_vm_count; ++i) if (g_vms[i].vm == id) {
        g_vms[i].dirty = TRUE;
        g_vms[i].retries = 0;
    }
    ReleaseSRWLockExclusive(&g_lock);
    network_drives_sync();
    if (g_wake) SetEvent(g_wake);
    network_drives_post();
}

BOOL network_drives_command(const wchar_t *action, const wchar_t *json)
{
    BOOL add = !wcscmp(action, L"addNetworkDrive"), remove = !wcscmp(action, L"removeNetworkDrive"),
        toggle = !wcscmp(action, L"enableNetworkDrive"), enabled = FALSE;
    if (!add && !remove && !toggle && wcscmp(action, L"reconnectNetworkDrives")) return FALSE;
    wchar_t text[ASB_VM_ID_TEXT_SIZE], letter[4] = L"", reply[512];
    UINT64 id = json_get_string(json, L"vmId", text, ARRAYSIZE(text)) ? asb_vm_id_parse_w(text) : 0;
    if (!id || !g_thread) return TRUE;
    if (add) {
        const wchar_t *error = add_drive(id, json);
        JsonBuilder jb;
        jb_init(&jb, reply, ARRAYSIZE(reply));
        jb_object_begin(&jb);
        jb_string(&jb, L"type", L"networkDriveAdded");
        jb_string(&jb, L"vmId", text);
        jb_string(&jb, L"error", error ? error : L"");
        jb_object_end(&jb);
        webview2_post(reply);
        if (error) return TRUE;
    }
    if (remove && json_get_string(json, L"letter", letter, ARRAYSIZE(letter))) {
        AcquireSRWLockExclusive(&g_lock);
        for (int i = 0; i < g_drive_count; ++i)
            if (g_drives[i].vm == id && g_drives[i].letter == letter[0]) g_drives[i].removing = TRUE;
        save_config();
        ReleaseSRWLockExclusive(&g_lock);
    }
    if (toggle && json_get_string(json, L"letter", letter, ARRAYSIZE(letter)) && json_get_bool(json, L"enabled", &enabled)) {
        AcquireSRWLockExclusive(&g_lock);
        for (int i = 0; i < g_drive_count; ++i) {
            Drive *d = &g_drives[i];
            if (d->vm != id || d->letter != letter[0] || d->removing) continue;
            d->disabled = !enabled;
            if (enabled) d->state = DRIVE_WAITING;
        }
        save_config();
        ReleaseSRWLockExclusive(&g_lock);
    }
    mark_dirty(id);
    return TRUE;
}

void network_drives_stop(void)
{
    if (!g_thread) return;
    g_notify = NULL;
    InterlockedExchange(&g_stop, 1);
    SetEvent(g_wake);
    /* Do not wait long for a large folder whose permissions are being changed. */
    WaitForSingleObject(g_thread, 10000);
    CloseHandle(g_thread);
    g_thread = NULL;
    AcquireSRWLockExclusive(&g_lock);
    for (int i = 0; i < g_vm_count; ++i) {
        for (int j = 0; j < g_drive_count; ++j)
            if (g_drives[j].vm == g_vms[i].vm && !g_drives[j].nas) delete_share(&g_drives[j]);
        set_firewall(g_vms[i].vm, NULL, NULL);
    }
    SecureZeroMemory(g_vms, sizeof(g_vms));
    g_vm_count = 0;
    ReleaseSRWLockExclusive(&g_lock);
}

void network_drives_remove_host_access(void)
{
    load_config();
    for (int i = 0; i < g_drive_count; ++i) {
        const Drive *d = &g_drives[i];
        if (d->nas) continue;
        PSID sid = account_sid(d->vm);
        delete_share(d);
        if (sid) revoke_folder(d->path, sid);
        free(sid);
    }
    for (int i = 0; i < g_drive_count; ++i) {
        if (g_drives[i].nas) continue;
        set_firewall(g_drives[i].vm, NULL, NULL);
        delete_account(g_drives[i].vm);
    }
}
