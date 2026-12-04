#pragma once
#include "../reporting/sharedHeaders/detRes.h"

// OS Check
void osCheck();

// Registry Check
void regScan();

// Event Viewer Check
void eventView();

// PowerShell History Check
void psHist();

// Start CMD Check
void startCMD();

// Audit recently created / modifed files in target directories
void recMod();

// Task Scheduler Check
void taskCheck();

// User Audit
void userAudit();

// MS Defender
void MSDefend();
// Called by regScan()
DetectionResult defenderServiceCheck();
DetectionResult defenderDriverCheck();