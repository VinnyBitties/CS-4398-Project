"""Read the verified Authenticode signer from Windows trust APIs."""

import ctypes as c
from ctypes import wintypes as w
from uuid import UUID


class WinTrustFile(c.Structure):
    _fields_ = [("size", w.DWORD), ("path", w.LPCWSTR), ("file", w.HANDLE), ("subject", c.c_void_p)]


class WinTrustData(c.Structure):
    _fields_ = [("size", w.DWORD), ("policy", c.c_void_p), ("sip", c.c_void_p),
                ("ui", w.DWORD), ("revocation", w.DWORD), ("choice", w.DWORD),
                ("file", c.POINTER(WinTrustFile)), ("action", w.DWORD), ("state", w.HANDLE),
                ("url", w.LPCWSTR), ("flags", w.DWORD), ("context", w.DWORD), ("signature_settings", c.c_void_p)]


class ProviderCertificate(c.Structure):
    # Only the documented prefix of CRYPT_PROVIDER_CERT is read.
    _fields_ = [("size", w.DWORD), ("certificate", c.c_void_p)]


def verified_signer(wintrust, state):
    wintrust.WTHelperProvDataFromStateData.argtypes = [w.HANDLE]
    wintrust.WTHelperProvDataFromStateData.restype = c.c_void_p
    wintrust.WTHelperGetProvSignerFromChain.argtypes = [c.c_void_p, w.DWORD, w.BOOL, w.DWORD]
    wintrust.WTHelperGetProvSignerFromChain.restype = c.c_void_p
    wintrust.WTHelperGetProvCertFromChain.argtypes = [c.c_void_p, w.DWORD]
    wintrust.WTHelperGetProvCertFromChain.restype = c.POINTER(ProviderCertificate)
    provider = wintrust.WTHelperProvDataFromStateData(state)
    signer = wintrust.WTHelperGetProvSignerFromChain(provider, 0, False, 0) if provider else None
    chain_leaf = wintrust.WTHelperGetProvCertFromChain(signer, 0) if signer else None
    return chain_leaf.contents.certificate if chain_leaf else None


def certificate_name(get_name, certificate, name_type, attribute=None):
    size = get_name(certificate, name_type, 0, attribute, None, 0)
    if size <= 1:
        return ""
    name = c.create_unicode_buffer(size)
    if get_name(certificate, name_type, 0, attribute, name, size) != size:
        return ""
    return name.value


def verify_windows_signature(path):
    wintrust = c.WinDLL("wintrust.dll", winmode=0x800)  # LOAD_LIBRARY_SEARCH_SYSTEM32
    verify = wintrust.WinVerifyTrust
    verify.argtypes = [w.HWND, c.c_void_p, c.POINTER(WinTrustData)]
    verify.restype = w.LONG
    policy = (c.c_ubyte * 16).from_buffer_copy(UUID("00aac56b-cd44-11d0-8cc2-00c04fc295ee").bytes_le)
    file = WinTrustFile(size=c.sizeof(WinTrustFile), path=path)
    # WTD_UI_NONE, WTD_CHOICE_FILE, WTD_STATEACTION_VERIFY, and cache-only retrieval.
    data = WinTrustData(size=c.sizeof(WinTrustData), ui=2, choice=1, file=c.pointer(file), action=1, flags=0x1000)
    try:
        code = verify(None, c.byref(policy), c.byref(data)) & 0xFFFFFFFF
        if code == 0x800B0100:  # TRUST_E_NOSIGNATURE
            return {"status": "unsigned"}
        if code in {0x80096010, 0x800B0004, 0x800B0109, 0x800B010C, 0x800B0111}:
            return {"status": "invalid", "reason": f"windows_trust_{code:08x}"}
        if code:
            return {"status": "unavailable", "reason": f"windows_trust_{code:08x}"}

        certificate = verified_signer(wintrust, data.state)
        if not certificate:
            return {"status": "unavailable", "reason": "verified_certificate_unavailable"}
        get_name = c.WinDLL("crypt32.dll", winmode=0x800).CertGetNameStringW
        get_name.argtypes = [c.c_void_p, w.DWORD, w.DWORD, c.c_void_p, w.LPWSTR, w.DWORD]
        get_name.restype = w.DWORD
        organization = certificate_name(get_name, certificate, 3, c.c_char_p(b"2.5.4.10"))  # CERT_NAME_ATTR_TYPE
        subject = certificate_name(get_name, certificate, 2, c.byref(w.DWORD(3)))  # CERT_NAME_RDN_TYPE, CERT_X500_NAME_STR
        signer_name = organization or certificate_name(get_name, certificate, 4)  # CERT_NAME_SIMPLE_DISPLAY_TYPE
        return {"status": "verified", "signer_subject": subject or None, "signer_name": signer_name or None,
                "publisher_key": " ".join(organization.casefold().split()) or None}
    finally:
        data.action = 2  # WTD_STATEACTION_CLOSE
        verify(None, c.byref(policy), c.byref(data))
