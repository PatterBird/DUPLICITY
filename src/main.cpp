// THIS PROJECT MUST BE RAN AS AN ADMINISTRATOR OR NT-SYSTEM. FAILURE TO DO SO WILL RESULT IN ERROR //

// TODO: FIX TIMESTAMPS FOR EVENTS. Switch A to W output.

#include "./reporting/queue.h"
#include "./reporting/sharedHeaders/shutdown.h"
#include "./reporting/sharedHeaders/safeWrite.h"
#include "./Session.h"
#include "./extended/extended.h"
#include "./antiAttackerAttempts/antiRTthoughts.h"
#include <iostream>
#include <chrono>
#include <thread>
#include <mutex>
#include <windows.h>

void extendedScan();

// DUPLICITY is verbose by default
int verbose = 1;
BOOL users = TRUE;

int main(int argc, char *argv[]){
    // Enables color support for terminal output
    HANDLE hOut = GetStdHandle(STD_OUTPUT_HANDLE);
    DWORD dwMode = 0;
    if (GetConsoleMode(hOut, &dwMode)) {
        SetConsoleMode(hOut, dwMode | ENABLE_VIRTUAL_TERMINAL_PROCESSING);
    }

    HANDLE hMutex = CreateMutexW(NULL, FALSE, L"Global\\FSB_spyware_2026");
    DWORD mutexError = GetLastError();

    // Handle multipule relaunches from interfearing with the program
    if (hMutex == NULL) {
        std::cerr << "[!] Failed to create application mutex. Error: " << mutexError << '\n';
        OutputDebugStringW(L"[KD] Failed to create application mutex.");   // DbgPrint()
        return 1;
    }
    if (GetLastError() == ERROR_ALREADY_EXISTS) {
        std::wcout << L"[!] DUPLICITY is already running.\n";
        CloseHandle(hMutex);
        OutputDebugStringW(L"[KD] Sucessfully closed the duplicate instance of DUPLICITY"); 
        return 0;
    }

    SetConsoleCtrlHandler(termKill, TRUE);
    int mode = 0;
    int defend = 0;

    // COM initialization
    HRESULT comTime = CoInitializeSecurity(nullptr, -1, nullptr, nullptr, RPC_C_AUTHN_LEVEL_PKT_PRIVACY, RPC_C_IMP_LEVEL_IMPERSONATE, nullptr, EOAC_NONE, nullptr);

    // Threads
    std::thread etwThread;
    std::thread extThread;
    std::thread MSThread;
    std::thread alertThread;

    // Welcome Info
    std::wcout << L"#########################################################" << std::endl;
    std::wcout << L"############### STARTING DUPLICITY [ALPHA] ##############" << std::endl;
    std::wcout << L"#########################################################" << std::endl;
    std::wcout << L"      To see a list of features, use the -h flag\n" << std::endl;
    
    // OS name & info
    osCheck();

    // CMDline flag parser
    int i = 1;
    while (i < argc) {

        std::string flag = argv[i];

        if (flag == "-d" || flag == "--defender") {
            defend = 1;
        }else if (flag == "-eu" || flag == "--extended-user") {
            mode = 1;
        }else if (flag == "-e" || flag == "--extended") {
            mode = 1;
            users = FALSE;
        }else if (flag == "-eou" || flag == "--extended-only-user") {
            mode = 2;
        }else if (flag == "-eo" || flag == "--extended-only") {
            mode = 2;
            users = FALSE;
        }else if (flag == "-h" || flag == "--help") {
            std::wcout << L"[?] Usage: duplicity.exe [options]" << std::endl;
            std::wcout << L"   [+] Options:" << std::endl;
            std::wcout << L"\t-d, --defender \t\tRuns a Defender full scan periodically." << std::endl;
            std::wcout << L"\t-e, --extended \t\tRuns the extended scan without querying users & groups." << std::endl;
            std::wcout << L"\t-eu, --extended-user \tEnables extended monitoring along with ETW." << std::endl;
            std::wcout << L"\t-eo, --extended-only \tRuns only the extended scan without querying users & groups (no ETW)" << std::endl;
            std::wcout << L"\t-eou, --extended-only-user \tRuns only the extended monitoring features (no ETW)." << std::endl;
            std::wcout << L"\t-f, --file \t\tSpecify the file to log the results to. (Not implemented)" << std::endl;  // ToDo: Implement
            std::wcout << L"\t-h, --help \t\tDisplays the help page." << std::endl;
            std::wcout << L"\n" << std::endl;
            return 0;
        }else if (flag == "-f" || flag == "--file") {
            verbose = 0;
            std::wcout << L"[!] Logging output to..." << std::endl;
            std::wcout << L"\n" << std::endl;
        }else {
            std::wcout << "[!] Unknown flag :(" << std::endl;
            std::wcout << L"\n" << std::endl;
            return 0;
        }
        i++;
    }

    // MS Defender
    if (defend == 1) {
        MSThread = std::thread(MSDefend);
    }

    // Start antiRT behavior
    //goAwayRT();

    // Start the AlertWorker thread
    alertThread = std::thread(alertWorker);

    // Start the ETW session with threading
    if (mode != 2) {
        etwThread = std::thread(StartEtwSession);
    }

    // Start extended features with threading
    if (mode == 1 || mode == 2){
        extThread = std::thread(extendedScan);
    }

    // Wait till running state is changed to false
    while (running){
        std::this_thread::sleep_for(std::chrono::milliseconds(500));
    }

    // Handle shutdown signal
    cleanKill();

    // Join threads & clean up handles before killing!
    if (alertThread.joinable()) { alertThread.join(); }
    if (extThread.joinable()) { extThread.join(); }
    if (etwThread.joinable()) { etwThread.join(); }
    if (MSThread.joinable()) { MSThread.join(); }
    CloseHandle(hMutex);

    return 0;
}


// Extended is everything except ETW
void extendedScan() {
    while (running) {
        {
            std::lock_guard<std::mutex> lock(cmdMutex);
            std::wcout << L"\n########## BEGINING EXTENDED SYSTEM SCAN [BETA] ########## " << std::endl;
            std::wcout << L"\n     This scan will run automatically every 7 min \n" << std::endl;
            SYSTEMTIME st;
            GetLocalTime(&st);
            std::wcout << L"    #### Scan Start Time: " << st.wYear << L"/" << st.wMonth << L"/" << st.wDay << L" " << st.wHour << L":" << st.wMinute << L":" << st.wSecond << " ####\n" << std::endl;

            std::wcout << L"~~~ Begining System Profile of Users, Groups, Files, Configurations and Services ~~~" << std::endl;
            std::wcout << L"\n[?] User Audit Check\n" << std::endl;
            users ? userAudit() : (void)(std::wcout << L"\t[-] User Audit Skipped\n");
            std::wcout << L"\n[?] Common Services Check\n" << std::endl;
            std::wcout << L"\t[-] Not yet implemented..." << std::endl;
            //commonServices(); // Finds common services (IIS, FTP, SSH, RDP, SMB, Etc. and grabs their importaint config info.
            std::wcout << L"\n[?] Common Misconfigurations Check\n" << std::endl;
            std::wcout << L"\t[-] Not yet implemented..." << std::endl;
            //misconfig() // Checks for potentially dangerous configurations. (Non-AD specific)
            std::wcout << L"\n[?] Locating Recently Modified or Created Files in Target Directories\n" << std::endl;
            recMod();

            std::wcout << L"\n~~~ Begining System Investigation of CMD Artifacts & System Logs ~~~" << std::endl;
            std::wcout << L"\n[?] Event Viewer\n" << std::endl;
            eventView();
            std::wcout << L"\n[?] PowerShell History Artifacts\n" << std::endl;
            psHist();
            std::wcout << L"[?] Registry / Config Check\n" << std::endl;
            regScan();
            std::wcout << L"\n[?] Startup CMD Check (May overlap with Registry Findings)\n" << std::endl;
            startCMD();

            std::wcout << L"~~~ Mapping Correlation of XXX ~~~" << std::endl;
            std::wcout << L"\t[-] Not yet implemented..." << std::endl;

            std::wcout << L"\n~~~ Identifying Other Artifacts for Furthur Investigation ~~~" << std::endl;
            std::wcout << L"\n[?] Task Scheduler Check\n" << std::endl;
            taskCheck();

            std::wcout << L"\n~~~ CHECKS COMPLETED - Review results and resolve potentialy problamatic entries if found ~~~\n" << std::endl;
            // Save results to file - todo
        }

        for (int i = 0; i < 420 && running; i++){
            std::this_thread::sleep_for(std::chrono::seconds(1));
        }
    }
}
