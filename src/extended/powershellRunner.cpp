#include "./extended.h"
#include "windows.h"
#include <bcrypt.h>
#include <iostream>
#include <sstream>
#include <fstream>

#pragma comment(lib, "bcrypt.lib")

void runScript(std::wstring cmd);

//std::wstring dirPath = L"";

// Add a hash keys for each PS script used. Very importaint for security reasons as the scripts will be ran repeatedly with Admin privs.
// To generate the hash for a file run > ((Get-FileHash .\<file.ps1>).Hash -split '(..)' -ne '' | ForEach-Object { "0x$_" }) -join ', '
static const UCHAR kEvtHash[32] = {
    0x7B, 0x11, 0x03, 0x6B, 0xCE, 0xC9, 0xA3, 0x20, 0xB7, 0x4A, 0x2B, 0x85, 0x4E, 0x40, 0xA3, 0x9F, 0x76, 0x65, 0x09, 0xEB, 0x10, 0x55, 0xA9, 0x92, 0x7B, 0x3C, 0x35, 0x98, 0x5C, 0x10, 0x70, 0x0D
};
static const UCHAR kPSHist[32] = {
    0x4E, 0xA5, 0xF6, 0x68, 0xFC, 0xE1, 0x0F, 0x0E, 0xD9, 0xF5, 0x0D, 0x3C, 0xAB, 0xD6, 0x49, 0x8C, 0xCE, 0x50, 0x7E, 0xB4, 0xD7, 0xA0, 0x14, 0xDE, 0x23, 0xF3, 0x8D, 0x93, 0x12, 0x9F, 0x43, 0x32
};
static const UCHAR kModORNew[32] = {
    0x0E, 0x09, 0x76, 0xE8, 0x5B, 0x0F, 0x6C, 0x5B, 0xF0, 0xC2, 0x0E, 0xEA, 0x9C, 0x10, 0x35, 0x2A, 0xFB, 0xA7, 0xA4, 0xCD, 0x8A, 0x11, 0x71, 0x3E, 0x9B, 0x87, 0x43, 0x68, 0x03, 0xC7, 0xB3, 0x49
};
static const UCHAR kStartCMD[32] = {
    0x57, 0xA9, 0x73, 0xC4, 0x12, 0x8B, 0x9D, 0x79, 0x65, 0xC5, 0x5D, 0x8F, 0x57, 0x42, 0x85, 0xFF, 0xF5, 0x45, 0xC0, 0xAA, 0x09, 0x5B, 0xBF, 0xDB, 0xFA, 0x0D, 0xC8, 0x04, 0x9B, 0x21, 0x57, 0x52
};

BOOL hashCheck(LPCWSTR file, const UCHAR expectedHash[32]) {
    std::ifstream f(file, std::ios::binary);
    if (!f) { return FALSE; }
    std::stringstream ss;
    ss << f.rdbuf();
    std::string data = ss.str();

    UCHAR hash[32];
    if (BCryptHash(BCRYPT_SHA256_ALG_HANDLE, nullptr, 0, (PUCHAR)data.data(), (ULONG)data.size(), hash, 32) != 0) { 
        std::wcout << L"\t[DEBUG] Failed to calculate hash value." << std::endl;
        return FALSE; 
    }
    
    if (std::memcmp(expectedHash, hash, 32) == 0) { return 1; }
    std::wcout << L"\t[DEBUG] The calcuated hash value is: " << &hash << std::endl;
    return FALSE; // failed hash check
}

std::wstring getPath(){
    wchar_t path[MAX_PATH];
    DWORD length = GetModuleFileNameW(nullptr, path, MAX_PATH);

    if (length == 0 || length >= MAX_PATH) {return L"";}

    std::wstring fullPath(path, length);
    return fullPath.substr(0, fullPath.find_last_of(L"\\/"));

}

void eventView() {
    std::wstring dir = getPath();
    if (dir.empty()) {
        std::wcout << L"Unable to determine path. Skipping the 'eventViewer.ps1' PowerShell script." << std::endl;
        return;
    }

    std::wstring evtPath = dir + L"\\DUPLICITY_PowerShell\\eventViewer.ps1";

    if (!hashCheck(evtPath.c_str(), kEvtHash)) {
        std::wcout << L"\t### WARNING ###" << std::endl;
        std::wcout << L"\t[!] The 'eventViewer.ps1' script failed the hash check! \n\t    [-] Check skipped for security reasons, and please ensure the PS file has not been tampered with\n" << std::endl;
        return;
    }

    std::wstring cmd = L"powershell.exe -NoProfile -ExecutionPolicy Bypass -File " + evtPath;

    runScript(cmd);
}

void psHist() {
    std::wstring dir = getPath();
    if (dir.empty()) {
        std::wcout << L"Unable to determine path. Skipping the 'psHistory.ps1' PowerShell script." << std::endl;
        return;
    }

    std::wstring psPath = dir + L"\\DUPLICITY_PowerShell\\psHistory.ps1"; 
    
    if (!hashCheck(psPath.c_str(), kPSHist)) {
        std::wcout << L"\t### WARNING ###" << std::endl;
        std::wcout << L"\t[!] The 'psHistory.ps1' script failed the hash check!\n\t    [-] Check skipped for security reasons, and please ensure the PS file has not been tampered with\n" << std::endl;
        return;
    }

    std::wstring cmd = L"powershell.exe -NoProfile -ExecutionPolicy Bypass -File " + psPath;

    runScript(cmd);
}

void recMod() {
    std::wstring dir = getPath();
    if (dir.empty()) {
        std::wcout << L"Unable to determine path. Skipping the 'modORnew.ps1' PowerShell script." << std::endl;
        return;
    }

    std::wstring recModPath = dir + L"\\DUPLICITY_PowerShell\\modORnew.ps1";

    if (!hashCheck(recModPath.c_str(), kModORNew)) {
        std::wcout << L"\t### WARNING ###" << std::endl;
        std::wcout << L"\t[!] The 'modORnew.ps1' script failed the hash check!\n\t    [-] Check skipped for security reasons, and please ensure the PS file has not been tampered with\n" << std::endl;
        return;
    }

    std::wstring cmd = L"powershell.exe -NoProfile -ExecutionPolicy Bypass -File " + recModPath;

    runScript(cmd);
}

void startCMD() {
    std::wstring dir = getPath();
    if (dir.empty()) {
        std::wcout << L"Unable to determine path. Skipping the 'startCMD.ps1' PowerShell script." << std::endl;
        return;
    }

    std::wstring startPath = dir + L"\\DUPLICITY_PowerShell\\startCMD.ps1"; 

    if (!hashCheck(startPath.c_str(), kStartCMD)) {
        std::wcout << L"\t### WARNING ###" << std::endl;
        std::wcout << L"\t[!] The 'startCMD.ps1' script failed the hash check!\n\t    [-] Check skipped for security reasons, and please ensure the PS file has not been tampered with\n" << std::endl;
        return;
    }

    std::wstring cmd = L"powershell.exe -NoProfile -ExecutionPolicy Bypass -File " + startPath;

    runScript(cmd);
}

void runScript(std::wstring cmd) {
    STARTUPINFOW startInfo = { sizeof(startInfo) };
    PROCESS_INFORMATION procInfo;

    BOOL success = CreateProcessW(nullptr, &cmd[0], nullptr, nullptr, FALSE, 0, nullptr, nullptr, &startInfo, &procInfo);

    if (success) {
        // Wait for the script to finish
        WaitForSingleObject(procInfo.hProcess, INFINITE);

        CloseHandle(procInfo.hProcess);
        CloseHandle(procInfo.hThread);
    }else {
        std::wcerr << L"CreateProcessW failed. Error: " << GetLastError() << std::endl;
    }

}