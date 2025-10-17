#include <windows.h>
#include <psapi.h>
#include <iostream>
#include <fstream>
#include <vector>
#include <string>
#include <random>
#include <iomanip>
#include <sstream>
#include <algorithm>
#include <direct.h>
#include <io.h>
#include <ctime>
#include <memory>
#include <sqlite3.h>

using namespace std;

// ================================================
// WINDOWS CRITICAL SECTION WRAPPER
// ================================================

class CriticalSection {
private:
    CRITICAL_SECTION cs;
public:
    CriticalSection() { InitializeCriticalSection(&cs); }
    ~CriticalSection() { DeleteCriticalSection(&cs); }
    void lock() { EnterCriticalSection(&cs); }
    void unlock() { LeaveCriticalSection(&cs); }
};

class ScopedLock {
private:
    CriticalSection& cs;
public:
    ScopedLock(CriticalSection& c) : cs(c) { cs.lock(); }
    ~ScopedLock() { cs.unlock(); }
};

// ================================================
// FILESYSTEM COMPATIBILITY
// ================================================

namespace fs_compat {
    bool exists(const string& path) {
        return _access(path.c_str(), 0) == 0;
    }

    bool create_directories(const string& path) {
        if (path.empty()) return false;
        string p = path;
        for (char &c : p) if (c == '/') c = '\\';

        bool hadTrailing = false;
        if (!p.empty() && (p.back() == '\\' || p.back() == '/')) {
            hadTrailing = true;
            p.pop_back();
        }

        string current;
        size_t start = 0;
        if (p.size() >= 2 && isalpha((unsigned char)p[0]) && p[1] == ':') {
            current = p.substr(0, 2);
            start = 2;
            if (p.size() > 2 && p[2] == '\\') {
                current += '\\';
                start = 3;
            }
        } else if (p.size() >= 2 && p[0] == '\\' && p[1] == '\\') {
            current = "\\\\";
            start = 2;
        }

        while (start <= p.size()) {
            size_t pos = p.find('\\', start);
            string token;
            if (pos == string::npos) {
                token = p.substr(start);
                start = p.size() + 1;
            } else {
                token = p.substr(start, pos - start);
                start = pos + 1;
            }
            if (!token.empty()) {
                if (!current.empty() && current.back() != '\\') current += '\\';
                current += token;
            }
            if (!current.empty() && !exists(current)) {
                if (_mkdir(current.c_str()) != 0) {
                    if (errno != EEXIST) return false;
                }
            }
            if (pos == string::npos) break;
        }

        if (hadTrailing) {
            if (!exists(path) && _mkdir(path.c_str()) != 0 && errno != EEXIST) return false;
        }
        return true;
    }

    bool remove(const string& path) {
        return DeleteFileA(path.c_str()) != 0;
    }

    vector<string> directory_iterator(const string& path) {
        vector<string> files;
        WIN32_FIND_DATAA findData;
        string normalized = path;
        for (char &c : normalized) if (c == '/') c = '\\';

        if (!normalized.empty() && normalized.back() == '\\') normalized.pop_back();
        string searchPath = normalized + "\\*";

        HANDLE hFind = FindFirstFileA(searchPath.c_str(), &findData);
        if (hFind == INVALID_HANDLE_VALUE) {
            return files;
        }

        do {
            string name = findData.cFileName;
            if (name == "." || name == "..") continue;
            if (findData.dwFileAttributes & FILE_ATTRIBUTE_DIRECTORY) continue;
            files.push_back(normalized + "\\" + name);
        } while (FindNextFileA(hFind, &findData));

        FindClose(hFind);
        return files;
    }
}

// ================================================
// FILE MANAGER CLASS
// ================================================

class FileManager {
public:
    static bool readFile(const string& filename, vector<unsigned char>& outData) {
        ifstream file(filename.c_str(), ios::binary | ios::ate);
        if (!file) return false;

        streamsize size = file.tellg();
        if (size < 0 || size > 50 * 1024 * 1024) return false;
        file.seekg(0, ios::beg);

        outData.resize(static_cast<size_t>(size));
        if (size > 0) {
            if (!file.read(reinterpret_cast<char*>(&outData[0]), size)) {
                return false;
            }
        }
        return true;
    }

    static bool writeFile(const string& filename, const vector<unsigned char>& data) {
        ofstream file(filename.c_str(), ios::binary | ios::trunc);
        if (!file) return false;
        
        if (!data.empty()) {
            if (!file.write(reinterpret_cast<const char*>(&data[0]), data.size())) {
                return false;
            }
        }
        file.close();
        return file.good();
    }

    static vector<string> getFilesInDirectory(const string& directory) {
        return fs_compat::directory_iterator(directory);
    }

    static bool createDirectory(const string& path) {
        return fs_compat::create_directories(path);
    }

    static bool exists(const string& path) {
        return fs_compat::exists(path);
    }

    static bool removeFile(const string& path) {
        return fs_compat::remove(path);
    }

    static string generateTempFilename(const string& extension = ".pdf") {
        stringstream ss;
        ss << "temp_" << GetCurrentProcessId() 
           << "_" << GetTickCount() 
           << "_" << (rand() % 10000) 
           << extension;
        return ss.str();
    }
};

// ================================================
// TYPES & ENUMS
// ================================================

enum FuzzResult {
    NORMAL = 0,
    CRASH_DETECTED = 1,
    TIMEOUT = 2,
    INVALID_INPUT = 3,
    HARNESS_ERROR = 4
};

struct CrashData {
    vector<unsigned char> triggeringInput;
    string crashType;
    size_t crashAddress;
    string stackTrace;
    time_t timestamp;
    size_t iterationNumber;
    DWORD exitCode;
    string filename;
    size_t inputSize;
    string mutatorUsed;
};

struct FuzzingStats {
    size_t totalIterations;
    size_t totalCrashes;
    size_t totalTimeouts;
    size_t totalErrors;
    time_t startTime;
    time_t endTime;
    double executionRate;
};

struct Config {
    string executablePath;
    unsigned int timeoutMs;
    string seedDirectory;
    string outputDirectory;
    string crashDirectory;
    string logFile;
    string statsFile;
    string databaseFile;
    size_t maxInputSize;

    Config() {
        const char* possiblePaths[] = {
            "C:\\Program Files\\SumatraPDF\\SumatraPDF.exe",
            "C:\\Program Files (x86)\\SumatraPDF\\SumatraPDF.exe",
            "C:\\Program Files\\SumatraPDF\\SumatraPDF-3.5.2-64.exe",
            "sumatrapdf.exe",
            ".\\SumatraPDF.exe"
        };
        
        for (const char* path : possiblePaths) {
            if (FileManager::exists(path)) {
                executablePath = path;
                cout << "[INFO] Found SumatraPDF executable at: " << path << endl;
                break;
            }
        }
        
        if (executablePath.empty()) {
            executablePath = "C:\\Program Files\\SumatraPDF\\SumatraPDF.exe";
            cout << "[WARNING] Using default path: " << executablePath << endl;
        }

        timeoutMs = 5000;
        seedDirectory = ".\\inputs\\seeds\\";
        outputDirectory = ".\\outputs\\";
        crashDirectory = ".\\outputs\\crashes\\";
        logFile = ".\\outputs\\fuzzing.log";
        statsFile = ".\\outputs\\fuzzing_stats.txt";
        databaseFile = ".\\outputs\\fuzzing.db";
        maxInputSize = 10 * 1024 * 1024;
    }
};

// ================================================
// DATABASE MANAGER CLASS
// ================================================

class DatabaseManager {
private:
    sqlite3* db;
    CriticalSection dbMutex;
    string dbPath;

public:
    DatabaseManager() : db(nullptr) {}
    
    ~DatabaseManager() {
        if (db) {
            sqlite3_close(db);
        }
    }
  
    bool initialize(const string& databasePath) {
        dbPath = databasePath;
        
        // Create directory if it doesn't exist
        size_t lastSlash = databasePath.find_last_of("\\/");
        if (lastSlash != string::npos) {
            string dir = databasePath.substr(0, lastSlash);
            FileManager::createDirectory(dir);
        }

        // Open database
        int rc = sqlite3_open(databasePath.c_str(), &db);
        if (rc) {
            cerr << "[ERROR] Can't open database: " << sqlite3_errmsg(db) << endl;
            return false;
        }

        cout << "[INFO] Database opened successfully: " << databasePath << endl;

        // Create tables if they don't exist
        const char* createCrashTableSQL = 
            "CREATE TABLE IF NOT EXISTS crashes ("
            "id INTEGER PRIMARY KEY AUTOINCREMENT,"
            "timestamp INTEGER NOT NULL,"
            "iteration INTEGER NOT NULL,"
            "crash_type TEXT NOT NULL,"
            "exit_code INTEGER NOT NULL,"
            "filename TEXT NOT NULL,"
            "input_size INTEGER NOT NULL,"
            "mutator_used TEXT NOT NULL,"
            "crash_data BLOB,"
            "human_time TEXT"
            ");";

        const char* createSessionTableSQL =
            "CREATE TABLE IF NOT EXISTS sessions ("
            "id INTEGER PRIMARY KEY AUTOINCREMENT,"
            "start_time INTEGER NOT NULL,"
            "end_time INTEGER NOT NULL,"
            "total_iterations INTEGER NOT NULL,"
            "total_crashes INTEGER NOT NULL,"
            "total_timeouts INTEGER NOT NULL,"
            "total_errors INTEGER NOT NULL,"
            "execution_rate REAL NOT NULL,"
            "human_start_time TEXT,"
            "human_end_time TEXT"
            ");";

        char* errorMsg = nullptr;
        
        rc = sqlite3_exec(db, createCrashTableSQL, nullptr, nullptr, &errorMsg);
        if (rc != SQLITE_OK) {
            cerr << "[ERROR] SQL error (crashes): " << errorMsg << endl;
            sqlite3_free(errorMsg);
            return false;
        }

        rc = sqlite3_exec(db, createSessionTableSQL, nullptr, nullptr, &errorMsg);
        if (rc != SQLITE_OK) {
            cerr << "[ERROR] SQL error (sessions): " << errorMsg << endl;
            sqlite3_free(errorMsg);
            return false;
        }

        cout << "[INFO] Database tables created successfully" << endl;
        return true;
    }

    bool saveCrash(const CrashData& crashData) {
        ScopedLock lock(dbMutex);
        
        const char* insertSQL = 
            "INSERT INTO crashes (timestamp, iteration, crash_type, exit_code, filename, input_size, mutator_used, crash_data, human_time) "
            "VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?);";
        
        sqlite3_stmt* stmt;
        int rc = sqlite3_prepare_v2(db, insertSQL, -1, &stmt, nullptr);
        if (rc != SQLITE_OK) {
            cerr << "[ERROR] Failed to prepare statement: " << sqlite3_errmsg(db) << endl;
            return false;
        }

        // Bind parameters
        sqlite3_bind_int64(stmt, 1, crashData.timestamp);
        sqlite3_bind_int(stmt, 2, static_cast<int>(crashData.iterationNumber));
        sqlite3_bind_text(stmt, 3, crashData.crashType.c_str(), -1, SQLITE_TRANSIENT);
        sqlite3_bind_int(stmt, 4, crashData.exitCode);
        sqlite3_bind_text(stmt, 5, crashData.filename.c_str(), -1, SQLITE_TRANSIENT);
        sqlite3_bind_int(stmt, 6, static_cast<int>(crashData.inputSize));
        sqlite3_bind_text(stmt, 7, crashData.mutatorUsed.c_str(), -1, SQLITE_TRANSIENT);
        
        // Store crash data as blob
        if (!crashData.triggeringInput.empty()) {
            sqlite3_bind_blob(stmt, 8, crashData.triggeringInput.data(), 
                             static_cast<int>(crashData.triggeringInput.size()), SQLITE_TRANSIENT);
        } else {
            sqlite3_bind_null(stmt, 8);
        }

        // Human readable time
        char timeBuffer[64];
        struct tm* timeinfo = localtime(&crashData.timestamp);
        strftime(timeBuffer, sizeof(timeBuffer), "%Y-%m-%d %H:%M:%S", timeinfo);
        sqlite3_bind_text(stmt, 9, timeBuffer, -1, SQLITE_TRANSIENT);

        rc = sqlite3_step(stmt);
        bool success = (rc == SQLITE_DONE);
        
        if (!success) {
            cerr << "[ERROR] Failed to execute statement: " << sqlite3_errmsg(db) << endl;
        }

        sqlite3_finalize(stmt);
        return success;
    }

    bool saveSessionStats(const FuzzingStats& stats) {
        ScopedLock lock(dbMutex);
        
        const char* insertSQL = 
            "INSERT INTO sessions (start_time, end_time, total_iterations, total_crashes, total_timeouts, total_errors, execution_rate, human_start_time, human_end_time) "
            "VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?);";
        
        sqlite3_stmt* stmt;
        int rc = sqlite3_prepare_v2(db, insertSQL, -1, &stmt, nullptr);
        if (rc != SQLITE_OK) {
            cerr << "[ERROR] Failed to prepare statement: " << sqlite3_errmsg(db) << endl;
            return false;
        }

        // Bind parameters
        sqlite3_bind_int64(stmt, 1, stats.startTime);
        sqlite3_bind_int64(stmt, 2, stats.endTime);
        sqlite3_bind_int(stmt, 3, static_cast<int>(stats.totalIterations));
        sqlite3_bind_int(stmt, 4, static_cast<int>(stats.totalCrashes));
        sqlite3_bind_int(stmt, 5, static_cast<int>(stats.totalTimeouts));
        sqlite3_bind_int(stmt, 6, static_cast<int>(stats.totalErrors));
        sqlite3_bind_double(stmt, 7, stats.executionRate);

        // Human readable times
        char startBuffer[64], endBuffer[64];
        struct tm* startInfo = localtime(&stats.startTime);
        struct tm* endInfo = localtime(&stats.endTime);
        
        strftime(startBuffer, sizeof(startBuffer), "%Y-%m-%d %H:%M:%S", startInfo);
        strftime(endBuffer, sizeof(endBuffer), "%Y-%m-%d %H:%M:%S", endInfo);
        
        sqlite3_bind_text(stmt, 8, startBuffer, -1, SQLITE_TRANSIENT);
        sqlite3_bind_text(stmt, 9, endBuffer, -1, SQLITE_TRANSIENT);

        rc = sqlite3_step(stmt);
        bool success = (rc == SQLITE_DONE);
        
        if (!success) {
            cerr << "[ERROR] Failed to execute statement: " << sqlite3_errmsg(db) << endl;
        }

        sqlite3_finalize(stmt);
        return success;
    }

    void printRecentCrashes(int limit = 10) {
        ScopedLock lock(dbMutex);
        
        const char* querySQL = 
            "SELECT human_time, iteration, crash_type, exit_code, filename, input_size "
            "FROM crashes ORDER BY id DESC LIMIT ?;";
        
        sqlite3_stmt* stmt;
        int rc = sqlite3_prepare_v2(db, querySQL, -1, &stmt, nullptr);
        if (rc != SQLITE_OK) {
            cerr << "[ERROR] Failed to prepare statement: " << sqlite3_errmsg(db) << endl;
            return;
        }

        sqlite3_bind_int(stmt, 1, limit);

        cout << "\n=== RECENT CRASHES FROM DATABASE ===" << endl;
        cout << left << setw(20) << "Timestamp" 
             << setw(10) << "Iteration" 
             << setw(25) << "Crash Type" 
             << setw(12) << "Exit Code" 
             << setw(20) << "Filename" 
             << setw(10) << "Size" << endl;
        cout << string(97, '-') << endl;

        int count = 0;
        while (sqlite3_step(stmt) == SQLITE_ROW) {
            string timestamp = reinterpret_cast<const char*>(sqlite3_column_text(stmt, 0));
            int iteration = sqlite3_column_int(stmt, 1);
            string crashType = reinterpret_cast<const char*>(sqlite3_column_text(stmt, 2));
            int exitCode = sqlite3_column_int(stmt, 3);
            string filename = reinterpret_cast<const char*>(sqlite3_column_text(stmt, 4));
            int inputSize = sqlite3_column_int(stmt, 5);

            cout << left << setw(20) << timestamp
                 << setw(10) << iteration
                 << setw(25) << (crashType.length() > 23 ? crashType.substr(0, 23) + ".." : crashType)
                 << setw(12) << exitCode
                 << setw(20) << (filename.length() > 18 ? filename.substr(0, 18) + ".." : filename)
                 << setw(10) << inputSize << endl;
            
            count++;
        }

        if (count == 0) {
            cout << "[INFO] No crashes found in database." << endl;
        }

        sqlite3_finalize(stmt);
    }

    int getTotalCrashes() {
        ScopedLock lock(dbMutex);
        
        const char* querySQL = "SELECT COUNT(*) FROM crashes;";
        sqlite3_stmt* stmt;
        int rc = sqlite3_prepare_v2(db, querySQL, -1, &stmt, nullptr);
        if (rc != SQLITE_OK) {
            return 0;
        }

        int count = 0;
        if (sqlite3_step(stmt) == SQLITE_ROW) {
            count = sqlite3_column_int(stmt, 0);
        }

        sqlite3_finalize(stmt);
        return count;
    }
};

// ================================================
// STATS MANAGER
// ================================================

class StatsManager {
private:
    string statsFile;
    CriticalSection statsMutex;
    DatabaseManager* dbManager;

    vector<string> splitString(const string& str, char delimiter) {
        vector<string> tokens;
        stringstream ss(str);
        string token;
        while (getline(ss, token, delimiter)) {
            tokens.push_back(token);
        }
        return tokens;
    }
    
    string timeToString(time_t timestamp) {
        char buffer[20];
        struct tm* timeinfo = localtime(&timestamp);
        strftime(buffer, sizeof(buffer), "%Y-%m-%d %H:%M:%S", timeinfo);
        return string(buffer);
    }

public:
    StatsManager(const string& filename) : statsFile(filename), dbManager(nullptr) {}
    
    void setDatabaseManager(DatabaseManager* db) {
        dbManager = db;
    }

    bool initialize() {
        FileManager::createDirectory(statsFile.substr(0, statsFile.find_last_of("\\/")));
        return true;
    }

    bool saveCrash(const CrashData& crashData) {
        ScopedLock lock(statsMutex);
        
        // Save to text file
        ofstream file(statsFile.c_str(), ios::app);
        if (!file.is_open()) return false;
        
        file << "CRASH|" << time(NULL) << "|" << crashData.iterationNumber << "|"
             << crashData.crashType << "|" << crashData.exitCode << "|"
             << crashData.filename << "|" << crashData.inputSize << "|"
             << crashData.mutatorUsed << endl;
        
        file.close();

        // Save to database
        if (dbManager) {
            return dbManager->saveCrash(crashData);
        }
        
        return true;
    }

    bool saveSessionStats(const FuzzingStats& stats) {
        ScopedLock lock(statsMutex);
        
        // Save to text file
        ofstream file(statsFile.c_str(), ios::app);
        if (!file.is_open()) return false;
        
        file << "SESSION|" << stats.startTime << "|" << stats.endTime << "|"
             << stats.totalIterations << "|" << stats.totalCrashes << "|"
             << stats.totalTimeouts << "|" << stats.totalErrors << "|"
             << stats.executionRate << endl;
        
        file.close();

        // Save to database
        if (dbManager) {
            return dbManager->saveSessionStats(stats);
        }
        
        return true;
    }

    void printRecentCrashes(int limit = 10) {
        ScopedLock lock(statsMutex);
        
        if (dbManager) {
            dbManager->printRecentCrashes(limit);
            return;
        }

        // Fallback to text file reading
        ifstream file(statsFile.c_str());
        if (!file.is_open()) {
            cout << "[INFO] No stats file found yet." << endl;
            return;
        }
        
        vector<string> crashLines;
        string line;
        
        while (getline(file, line)) {
            if (line.find("CRASH|") == 0) {
                crashLines.push_back(line);
            }
        }
        file.close();
        
        if (crashLines.empty()) {
            cout << "[INFO] No crashes recorded yet." << endl;
            return;
        }
        
        cout << "\n=== RECENT CRASHES ===" << endl;
        cout << left << setw(20) << "Timestamp" 
             << setw(10) << "Iteration" 
             << setw(25) << "Crash Type" 
             << setw(12) << "Exit Code" 
             << setw(20) << "Filename" << endl;
        cout << string(87, '-') << endl;
        
        int count = 0;
        for (int i = crashLines.size() - 1; i >= 0 && count < limit; i--, count++) {
            vector<string> parts = splitString(crashLines[i], '|');
            if (parts.size() >= 7) {
                time_t timestamp = stol(parts[1]);
                string timeStr = timeToString(timestamp);
                string iteration = parts[2];
                string crashType = parts[3];
                string exitCode = parts[4];
                string filename = parts[5];
                
                cout << left << setw(20) << timeStr
                     << setw(10) << iteration
                     << setw(25) << (crashType.length() > 23 ? crashType.substr(0, 23) + ".." : crashType)
                     << setw(12) << exitCode
                     << setw(20) << (filename.length() > 18 ? filename.substr(0, 18) + ".." : filename) << endl;
            }
        }
    }
};

// ================================================
// LOGGER
// ================================================

class Logger {
public:
    virtual void logInfo(const string& message) = 0;
    virtual void logError(const string& message) = 0;
    virtual void logCrash(const CrashData& crashData) = 0;
    virtual void flush() = 0;
    virtual ~Logger() {}
};

class CrashLogger : public Logger {
private:
    string crashDirectory;
    string logFile;
    ofstream logStream;
    size_t crashCount;
    CriticalSection logMutex;
    StatsManager* statsManager;

    string getTimestamp() {
        time_t now = time(NULL);
        char buf[32];
        struct tm* timeinfo = localtime(&now);
        strftime(buf, sizeof(buf), "%Y-%m-%d %H:%M:%S", timeinfo);
        return string(buf);
    }

public:
    CrashLogger() : crashCount(0), statsManager(nullptr) {}

    ~CrashLogger() {
        if (logStream.is_open()) {
            logStream.close();
        }
    }

    void setStatsManager(StatsManager* stats) {
        statsManager = stats;
    }

    bool initialize(const Config& config) {
        crashDirectory = config.crashDirectory;
        logFile = config.logFile;

        FileManager::createDirectory(crashDirectory);
        size_t lastSlash = logFile.find_last_of("\\/");
        if (lastSlash != string::npos) {
            FileManager::createDirectory(logFile.substr(0, lastSlash));
        }

        logStream.open(logFile.c_str(), ios::app);
        if (!logStream.is_open()) {
            cerr << "[ERROR] Could not open log file: " << logFile << endl;
            return false;
        }
        return true;
    }

    void logInfo(const string& message) {
        ScopedLock lock(logMutex);
        string timestamp = getTimestamp();
        if (logStream.is_open()) {
            logStream << "[" << timestamp << "] [INFO] " << message << endl;
            logStream.flush();
        }
        cout << "[INFO] " << message << endl;
    }

    void logError(const string& message) {
        ScopedLock lock(logMutex);
        string timestamp = getTimestamp();
        if (logStream.is_open()) {
            logStream << "[" << timestamp << "] [ERROR] " << message << endl;
            logStream.flush();
        }
        cerr << "[ERROR] " << message << endl;
    }

void logCrash(const CrashData& crashData) {
    ScopedLock lock(logMutex);
    crashCount++;

    string crashDir = "V:\\CYS!!!\\Projects\\Cpp ProjectUpdated\\Cpp Project\\outputs\\crashes\\";
    stringstream ss;
    ss << "crash_" << crashCount << "_iter_" << crashData.iterationNumber
       << "_exit_" << crashData.exitCode << ".pdf";
    string crashFilePath = crashDir + ss.str();

    cout << "[DEBUG] Attempting to save crash file: " << crashFilePath << std::endl;
    cout << "[DEBUG] Input size: " << crashData.triggeringInput.size() << " bytes" << std::endl;

    bool saved = FileManager::writeFile(crashFilePath, crashData.triggeringInput);

    if (saved) {
        CrashData updatedCrash = crashData;
        updatedCrash.filename = crashFilePath;
        updatedCrash.inputSize = crashData.triggeringInput.size();

        string timestamp = getTimestamp();
        if (logStream.is_open()) {
            logStream << "[" << timestamp << "] [CRASH #" << crashCount << "] "
                      << crashData.crashType << " - Exit Code: " << crashData.exitCode
                      << " - File: " << crashFilePath
                      << " - Size: " << crashData.triggeringInput.size() << " bytes" << std::endl;
            logStream.flush();
        }

        if (statsManager) {
            statsManager->saveCrash(updatedCrash);
        }
        cout << "*** CRASH #" << crashCount << " DETECTED! ***" << std::endl;
        cout << "    Type: " << crashData.crashType << std::endl;
        cout << "    Exit Code: " << crashData.exitCode << std::endl;
        cout << "    Saved to: " << crashFilePath << std::endl;
         if (crashData.crashType == "ERROR_LOADING") {
            std::cout << "[INFO] Malicious or malformed PDF detected: " << crashFilePath << std::endl;
            std::cout << "       SumatraPDF was unable to open this file (error code " << crashData.exitCode << ")." << std::endl;
        }
        cout << "    Input size: " << crashData.triggeringInput.size() << " bytes" << std::endl;
    } else {
        cerr << "[ERROR] Failed to save crash file: " << crashFilePath << std::endl;
    }
}



    void flush() {
        ScopedLock lock(logMutex);
        if (logStream.is_open()) {
            logStream.flush();
        }
    }

    size_t getCrashCount() const { 
        return crashCount; 
    }
};

// ================================================
// MUTATORS
// ================================================

class Mutator {
public:
    virtual bool mutate(vector<unsigned char>& data) = 0;
    virtual string getName() const = 0;
    virtual ~Mutator() {}
};

class BitFlipMutator : public Mutator {
public:
    bool mutate(vector<unsigned char>& data) {
        if (data.empty()) return false;
        size_t bitPos = rand() % (data.size() * 8);
        size_t bytePos = bitPos / 8;
        size_t bit = bitPos % 8;
        data[bytePos] ^= (1 << bit);
        return true;
    }
    string getName() const { return "BitFlip"; }
};

class ByteFlipMutator : public Mutator {
public:
    bool mutate(vector<unsigned char>& data) {
        if (data.empty()) return false;
        size_t pos = rand() % data.size();
        data[pos] = static_cast<unsigned char>(rand() % 256);
        return true;
    }
    string getName() const { return "ByteFlip"; }
};

class InsertBytesMutator : public Mutator {
public:
    bool mutate(vector<unsigned char>& data) {
        if (data.size() > 10 * 1024 * 1024) return false;
        size_t insertPos = rand() % (data.size() + 1);
        size_t insertCount = 1 + (rand() % 16);
        for (size_t i = 0; i < insertCount && data.size() < 10 * 1024 * 1024; i++) {
            data.insert(data.begin() + insertPos, static_cast<unsigned char>(rand() % 256));
        }
        return true;
    }
    string getName() const { return "InsertBytes"; }
};

class DeleteBytesMutator : public Mutator {
public:
    bool mutate(vector<unsigned char>& data) {
        if (data.size() <= 1) return false;
        size_t deleteCount = 1 + (rand() % min(data.size() / 2, static_cast<size_t>(16)));
        size_t deletePos = rand() % (data.size() - deleteCount + 1);
        data.erase(data.begin() + deletePos, data.begin() + deletePos + deleteCount);
        return true;
    }
    string getName() const { return "DeleteBytes"; }
};

class MagicNumberMutator : public Mutator {
public:
    bool mutate(vector<unsigned char>& data) {
        if (data.size() < 4) return false;
        
        static const DWORD magicNumbers[] = {
            0x00000000, 0xFFFFFFFF, 0x7FFFFFFF, 0x80000000,
            0x00000001, 0xFFFFFFFE
        };
        
        size_t pos = rand() % (data.size() - 3);
        DWORD magic = magicNumbers[rand() % 6];
        memcpy(&data[pos], &magic, sizeof(DWORD));
        return true;
    }
    string getName() const { return "MagicNumber"; }
};

// ================================================
// TARGET
// ================================================

class TargetFunction {
public:
    virtual FuzzResult execute(const vector<unsigned char>& input, CrashData& crashData) = 0;
    virtual ~TargetFunction() {}
};

class SumatraTarget : public TargetFunction {
private:
    string targetPath;
    unsigned int timeoutMs;
    size_t maxInputSize;

    string escapeCommandLineArg(const string& arg) {
        string escaped = "\"";
        for (size_t i = 0; i < arg.size(); i++) {
            char c = arg[i];
            if (c == '\"') {
                escaped += "\\\"";
            } else if (c == '\\') {
                escaped += "\\\\";
            } else {
                escaped += c;
            }
        }
        escaped += "\"";
        return escaped;
    }

    string getCrashType(DWORD exitCode) {
        switch (exitCode) {
            case 0xC0000005: return "ACCESS_VIOLATION";
            case 0xC000001D: return "ILLEGAL_INSTRUCTION";
            case 0xC0000094: return "INTEGER_DIVIDE_BY_ZERO";
            case 0xC00000FD: return "STACK_OVERFLOW";
            case 0xC000008E: return "FLOAT_DIVIDE_BY_ZERO";
            case 0xC000008C: return "ARRAY_BOUNDS_EXCEEDED";
            case 0xC0000409: return "STACK_BUFFER_OVERRUN";
            default: {
                stringstream ss;
                ss << "EXCEPTION_0x" << hex << uppercase << exitCode;
                return ss.str();
            }
        }
    }

public:
    SumatraTarget(const string& path, unsigned int timeout, size_t maxSize) 
        : targetPath(path), timeoutMs(timeout), maxInputSize(maxSize) {
        if (!FileManager::exists(targetPath)) {
            cerr << "[WARNING] Target executable not found: " << targetPath << endl;
        } else {
            cout << "[INFO] Target executable found: " << targetPath << endl;
        }
    }

FuzzResult execute(const vector<unsigned char>& input, CrashData& crashData) {
    if (input.empty() || input.size() > maxInputSize) {
        std::cout << "[DEBUG] Input empty or too large." << std::endl;
        return INVALID_INPUT;
    }

    string tempFile = FileManager::generateTempFilename(".pdf");
    if (!FileManager::writeFile(tempFile, input)) {
        std::cerr << "[ERROR] Couldn't write temp PDF: " << tempFile << std::endl;
        return HARNESS_ERROR;
    }
    std::cout << "[DEBUG] Created temp file: " << tempFile << " (" << input.size() << " bytes)" << std::endl;

    STARTUPINFOA si;
    PROCESS_INFORMATION pi;
    ZeroMemory(&si, sizeof(si));
    si.cb = sizeof(si);
    si.dwFlags = STARTF_USESHOWWINDOW;
    si.wShowWindow = SW_HIDE;
    ZeroMemory(&pi, sizeof(pi));

    string cmdLine = escapeCommandLineArg(targetPath) + " " + escapeCommandLineArg(tempFile);
    vector<char> cmdBuf(cmdLine.begin(), cmdLine.end());
    cmdBuf.push_back('\0');

    if (!CreateProcessA(NULL, &cmdBuf[0], NULL, NULL, FALSE, 
                        CREATE_NO_WINDOW, NULL, NULL, &si, &pi)) {
        DWORD err = GetLastError();
        std::cerr << "[ERROR] CreateProcess failed (Error " << err << ")" << std::endl;
        FileManager::removeFile(tempFile);
        return HARNESS_ERROR;
    }

    DWORD waitResult = WaitForSingleObject(pi.hProcess, timeoutMs);
    FuzzResult result = NORMAL;
    DWORD exitCode = 0;

    if (waitResult == WAIT_TIMEOUT) {
        TerminateProcess(pi.hProcess, 9);
        WaitForSingleObject(pi.hProcess, 1000);
        result = TIMEOUT;
        crashData.crashType = "TIMEOUT";
        crashData.exitCode = 9;
        crashData.filename = tempFile;
        crashData.triggeringInput = input;
        std::cout << "[DEBUG] TIMEOUT detected for: " << tempFile << std::endl;
    } else if (waitResult == WAIT_OBJECT_0) {
        if (GetExitCodeProcess(pi.hProcess, &exitCode)) {
            std::cout << "[DEBUG] Exit code: " << exitCode << " | File: " << tempFile << std::endl;
            if (exitCode == 0) {
                std::cout << "[INFO] SumatraPDF opened file successfully: " << tempFile << std::endl;
            } else if (
                exitCode == 0xC0000005 || exitCode == 0xC000001D ||
                exitCode == 0xC0000094 || exitCode == 0xC00000FD ||
                exitCode == 0xC000008E || exitCode >= 0x80000000) {
                result = CRASH_DETECTED;
                crashData.crashType = getCrashType(exitCode);
                crashData.exitCode = exitCode;
                crashData.timestamp = time(NULL);
                crashData.filename = tempFile;
                crashData.triggeringInput = input;
                std::cout << "[CRASH] True crash detected! Type: " << crashData.crashType << std::endl;
            } else {
                result = CRASH_DETECTED;
                crashData.crashType = "ERROR_LOADING";
                crashData.exitCode = exitCode;
                crashData.timestamp = time(NULL);
                crashData.filename = tempFile;
                crashData.triggeringInput = input;
                std::cout << "[ERROR] SumatraPDF could NOT open file (malicious/unopenable?): " << tempFile << std::endl;
            }
        }
    } else {
        result = HARNESS_ERROR;
        std::cerr << "[ERROR] Wait result not handled for: " << tempFile << std::endl;
    }

    CloseHandle(pi.hProcess);
    CloseHandle(pi.hThread);

    return result;
}



};


// ================================================
// HARNESS
// ================================================

class Harness {
private:
    TargetFunction* target;
    Logger* logger;
    vector<Mutator*> mutators;
    Config config;
    size_t iterationCount;
    size_t totalCrashes;
    size_t totalTimeouts;
    size_t totalErrors;
    StatsManager* statsManager;

    string toString(size_t val) {
        stringstream ss;
        ss << val;
        return ss.str();
    }

    string toStringDouble(double val) {
        stringstream ss;
        ss << fixed << setprecision(2) << val;
        return ss.str();
    }

public:
    Harness(TargetFunction* t, Logger* l, const Config& cfg)
        : target(t), logger(l), config(cfg), iterationCount(0), 
          totalCrashes(0), totalTimeouts(0), totalErrors(0), 
          statsManager(nullptr) {
    }

    ~Harness() {
        for (auto m : mutators) delete m;
        delete target;
    }

    void setStatsManager(StatsManager* stats) {
        statsManager = stats;
    }

    void addMutator(Mutator* m) {
        mutators.push_back(m);
    }

    void runFuzzingSession(size_t maxIterations) {
        logger->logInfo("=== Starting fuzzing session ===");
        logger->logInfo("Target: " + config.executablePath);
        logger->logInfo("Timeout: " + toString(config.timeoutMs) + "ms");
        logger->logInfo("Max iterations: " + toString(maxIterations));

        if (!FileManager::exists(config.executablePath)) {
            logger->logError("Target executable not found: " + config.executablePath);
            return;
        }

        if (!FileManager::exists(config.seedDirectory)) {
            logger->logError("Seed directory does not exist: " + config.seedDirectory);
            return;
        }

        vector<string> seedFiles = FileManager::getFilesInDirectory(config.seedDirectory);
        if (seedFiles.empty()) {
            logger->logError("No seed files found in: " + config.seedDirectory);
            return;
        }

        if (mutators.empty()) {
            logger->logError("No mutators registered.");
            return;
        }

        logger->logInfo("Found " + toString(seedFiles.size()) + " seed files");
        logger->logInfo("Registered " + toString(mutators.size()) + " mutators");

        // Load all seeds into memory
        vector<vector<unsigned char> > seeds;
        for (size_t i = 0; i < seedFiles.size(); i++) {
            vector<unsigned char> seed;
            if (FileManager::readFile(seedFiles[i], seed) && !seed.empty() && 
                seed.size() <= config.maxInputSize) {
                seeds.push_back(seed);
            }
        }

        if (seeds.empty()) {
            logger->logError("No valid seeds could be loaded");
            return;
        }

        logger->logInfo("Loaded " + toString(seeds.size()) + " valid seeds");
        logger->logInfo("Starting fuzzing loop...");

        time_t startTime = time(NULL);

        for (size_t i = 0; i < maxIterations; i++) {
            // Select random seed
            vector<unsigned char> input = seeds[rand() % seeds.size()];

            // Apply random number of mutations
            size_t mutationCount = 100;
            string mutatorUsed = "";
            
            for (size_t m = 0; m < mutationCount; m++) {
                Mutator* mutator = mutators[rand() % mutators.size()];
                mutator->mutate(input);
                if (!mutatorUsed.empty()) mutatorUsed += "+";
                mutatorUsed += mutator->getName();
            }

            CrashData crash;
            crash.iterationNumber = i;
            crash.triggeringInput = input;
            crash.mutatorUsed = mutatorUsed;

            FuzzResult result = target->execute(input, crash);

            if (result == CRASH_DETECTED) {
                totalCrashes++;
                logger->logCrash(crash);
            } else if (result == TIMEOUT) {
                totalTimeouts++;
            } else if (result == HARNESS_ERROR) {
                totalErrors++;
            }

            iterationCount++;

            // Progress update every 100 iterations
            if (i > 0 && i % 100 == 0) {
                time_t elapsed = time(NULL) - startTime;
                double rate = static_cast<double>(i) / (elapsed > 0 ? elapsed : 1);
                stringstream ss;
                ss << "Progress: " << i << "/" << maxIterations 
                   << " (" << fixed << setprecision(1) << (i * 100.0 / maxIterations) << "%) "
                   << "Rate: " << fixed << setprecision(2) << rate << " exec/s "
                   << "Crashes: " << totalCrashes;
                logger->logInfo(ss.str());
                logger->flush();
            }
        }


        time_t totalTime = time(NULL) - startTime;
        double avgRate = static_cast<double>(iterationCount) / (totalTime > 0 ? totalTime : 1);

        // Update session stats
        FuzzingStats stats;
        stats.totalIterations = iterationCount;
        stats.totalCrashes = totalCrashes;
        stats.totalTimeouts = totalTimeouts;
        stats.totalErrors = totalErrors;
        stats.startTime = startTime;
        stats.endTime = time(NULL);
        stats.executionRate = avgRate;

        if (statsManager) {
            statsManager->saveSessionStats(stats);
        }

        logger->logInfo("=== Fuzzing session complete ===");
        logger->logInfo("Total iterations: " + toString(iterationCount));
        logger->logInfo("Total crashes: " + toString(totalCrashes));
        logger->logInfo("Total timeouts: " + toString(totalTimeouts));
        logger->logInfo("Total errors: " + toString(totalErrors));
        logger->logInfo("Total time: " + toString(totalTime) + " seconds");
        logger->logInfo("Average rate: " + toStringDouble(avgRate) + " exec/s");

        // Print recent crashes
        if (statsManager) {
            statsManager->printRecentCrashes(5);
        }

        logger->flush();
    }
};

// ================================================
// MAIN
// ================================================

int main(int argc, char* argv[]) {
    srand(static_cast<unsigned>(time(NULL)));

    Config config;
    
    if (argc > 1) {
        config.executablePath = argv[1];
        cout << "[INFO] Using custom executable path: " << config.executablePath << endl;
    }

    if (!FileManager::exists(config.executablePath)) {
        cerr << "[ERROR] Target executable not found: " << config.executablePath << endl;
        return 1;
    }

    // CREATE DATABASE MANAGER
    DatabaseManager* dbManager = new DatabaseManager();
    if (!dbManager->initialize(config.databaseFile)) {
        cerr << "[ERROR] Database initialization failed!" << endl;
        return 1;
    }

    // Create stats manager
    StatsManager* statsManager = new StatsManager(config.statsFile);
    statsManager->setDatabaseManager(dbManager);
    statsManager->initialize();

    // Create logger
    CrashLogger* crashLogger = new CrashLogger();
    if (!crashLogger->initialize(config)) {
        cerr << "Warning: Logger initialization failed" << endl;
    }
    crashLogger->setStatsManager(statsManager);

    // Create target
    SumatraTarget* sumatraTarget = new SumatraTarget(
        config.executablePath, config.timeoutMs, config.maxInputSize
    );

    // Create harness
    Harness harness(sumatraTarget, crashLogger, config);
    harness.setStatsManager(statsManager);

    // Add mutators
    harness.addMutator(new BitFlipMutator());
    harness.addMutator(new ByteFlipMutator());
    harness.addMutator(new InsertBytesMutator());
    harness.addMutator(new DeleteBytesMutator());
    harness.addMutator(new MagicNumberMutator());

    // Run fuzzing
    size_t iterations = 1000;
    if (argc > 2) {
        iterations = atoi(argv[2]);
    }
    
    cout << "\n[INFO] Starting fuzzing with " << iterations << " iterations..." << endl;
    cout << "[INFO] Target: " << config.executablePath << endl;
    cout << "[INFO] Seeds: " << config.seedDirectory << endl;
    cout << "[INFO] Output: " << config.outputDirectory << endl;
    cout << "[INFO] Database: " << config.databaseFile << endl;
    cout << "============================================" << endl;
    
    harness.runFuzzingSession(iterations);

    // SHOW DATABASE INFO
    int totalCrashes = dbManager->getTotalCrashes();
    cout << "\n[INFO] Database Summary:" << endl;
    cout << "  - Total crashes in database: " << totalCrashes << endl;
    cout << "  - Database file: " << config.databaseFile << endl;
    
    cout << "\nFuzzing complete. Check the following files:" << endl;
    cout << "  - Log file: " << config.logFile << endl;
    cout << "  - Stats file: " << config.statsFile << endl;
    cout << "  - Crashes: " << config.crashDirectory << endl;
    cout << "  - Database: " << config.databaseFile << endl;

    delete dbManager;
    delete statsManager;
    return 0;
}