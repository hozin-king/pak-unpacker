#pragma once
/*
 * Patched copy of PR-Pak-Tool's PRLog.h (see ../README-PATCHES.md).
 * Original used printf() directly. This version routes every log line
 * through PakLogSink(), which the app sets to forward lines to Java
 * (progress + log view) and to logcat; the Linux test harness sets it
 * to print to stdout. Nothing else about the logging format changed.
 */

extern bool bShowLogs;

// Implemented in engine.cpp. Receives the fully formatted line
// (already includes the "[INFO] - " style prefix and trailing "\n").
void PakLogSink(int type, const char* msg);

// Implemented in engine.cpp. Called once per extracted entry with the
// stored-bytes SHA-1 check result (1 = match, 0 = mismatch, -1 = read error).
void PakRecordVerify(const char* name, int status);

enum PrintType
{
	PrintType_NONE = 0,
	PrintType_DEBUG,
	PrintType_LOG,
	PrintType_INFO,
	PrintType_ALERT,
	PrintType_ERROR,
	PrintType_WARNING,
	PrintType_SUCCESS
};
#define _NL "\n"

#define GetPref(_type,_fmt) \
_type == PrintType_DEBUG   ? 	"[DEBUG] - "	_fmt _NL :	\
_type == PrintType_LOG     ? 	/*"[LOG] - "*/	_fmt _NL :	\
_type == PrintType_INFO    ?	"[INFO] - "		_fmt _NL :	\
_type == PrintType_ALERT   ?	"[ALERT] - "	_fmt _NL :	\
_type == PrintType_ERROR   ?	"[ERROR] - "	_fmt _NL :	\
_type == PrintType_WARNING ?	"[WARN] - "		_fmt _NL :	\
_type == PrintType_SUCCESS ? 	"[SUCCESS] - "	_fmt _NL :	\
_fmt

#define PRINT(_type, _fmt, ...) do { \
	if (!(bShowLogs == 0 && (_type) == PrintType_LOG)) { \
		char _paklog_buf[2048]; \
		snprintf(_paklog_buf, sizeof(_paklog_buf), GetPref(_type, _fmt), ##__VA_ARGS__); \
		PakLogSink((int)(_type), _paklog_buf); \
	} } while (0)
