#include <windows.h>
#include <winsock2.h>
#include <ws2tcpip.h>
#include <iostream>
#include <fstream>
#include <sstream>
#include <string>
#include <vector>
#include <thread>
#include <atomic>
#include <sqlite3.h>
#include <direct.h>
#include <process.h>
#include <iomanip>
#include <chrono>
#include <map>

#pragma comment(lib, "ws2_32.lib")

using namespace std;

// ================================================
// CONFIGURATION
// ================================================

struct Config {
    int port = 8080;
    string webRoot = ".";
    string fuzzerPath = "fuzzer.exe";
    string sumatraPath = "SumatraPDF.exe";
    string databasePath = "outputs/fuzzing.db";
    string uploadDir = "inputs/uploaded";
};

// ================================================
// DATABASE MANAGER
// ================================================

class DatabaseManager {
private:
    sqlite3* db;
    string dbPath;

public:
    DatabaseManager(const string& path) : db(nullptr), dbPath(path) {}
    
    ~DatabaseManager() {
        if (db) sqlite3_close(db);
    }

    bool connect() {
        int rc = sqlite3_open(dbPath.c_str(), &db);
        if (rc) {
            cerr << "[SERVER] Can't open database: " << sqlite3_errmsg(db) << endl;
            return false;
        }
        cout << "[SERVER] Database connected: " << dbPath << endl;
        return true;
    }

    string getCrashesJSON() {
        if (!db) return "[]";
        
        sqlite3_stmt* stmt;
        const char* sql = "SELECT id, timestamp, iteration, crash_type, exit_code, filename, input_size, mutator_used FROM crashes ORDER BY id DESC LIMIT 50";
        
        stringstream json;
        json << "[";
        
        if (sqlite3_prepare_v2(db, sql, -1, &stmt, nullptr) == SQLITE_OK) {
            bool first = true;
            while (sqlite3_step(stmt) == SQLITE_ROW) {
                if (!first) json << ",";
                first = false;
                
                json << "{";
                json << "\"id\":" << sqlite3_column_int(stmt, 0) << ",";
                json << "\"timestamp\":" << sqlite3_column_int64(stmt, 1) << ",";
                json << "\"iteration\":" << sqlite3_column_int(stmt, 2) << ",";
                json << "\"crash_type\":\"";
                
                // Safe string handling
                const unsigned char* crash_type = sqlite3_column_text(stmt, 3);
                if (crash_type) json << crash_type;
                json << "\",";
                
                json << "\"exit_code\":" << sqlite3_column_int(stmt, 4) << ",";
                json << "\"filename\":\"";
                
                const unsigned char* filename = sqlite3_column_text(stmt, 5);
                if (filename) json << filename;
                json << "\",";
                
                json << "\"input_size\":" << sqlite3_column_int(stmt, 6) << ",";
                json << "\"mutator_used\":\"";
                
                const unsigned char* mutator_used = sqlite3_column_text(stmt, 7);
                if (mutator_used) json << mutator_used;
                json << "\"";
                
                json << "}";
            }
            sqlite3_finalize(stmt);
        }
        
        json << "]";
        return json.str();
    }

    string getStatsJSON() {
        if (!db) return "{}";
        
        stringstream json;
        json << "{";
        
        // Total crashes
        sqlite3_stmt* stmt;
        const char* sql1 = "SELECT COUNT(*) FROM crashes";
        if (sqlite3_prepare_v2(db, sql1, -1, &stmt, nullptr) == SQLITE_OK) {
            if (sqlite3_step(stmt) == SQLITE_ROW) {
                json << "\"total_crashes\":" << sqlite3_column_int(stmt, 0) << ",";
            }
            sqlite3_finalize(stmt);
        }
        
        // Recent session
        const char* sql2 = "SELECT total_iterations, total_crashes, execution_rate FROM sessions ORDER BY id DESC LIMIT 1";
        if (sqlite3_prepare_v2(db, sql2, -1, &stmt, nullptr) == SQLITE_OK) {
            if (sqlite3_step(stmt) == SQLITE_ROW) {
                json << "\"last_iterations\":" << sqlite3_column_int(stmt, 0) << ",";
                json << "\"last_crashes\":" << sqlite3_column_int(stmt, 1) << ",";
                json << "\"last_rate\":" << sqlite3_column_double(stmt, 2);
            } else {
                json << "\"last_iterations\":0,\"last_crashes\":0,\"last_rate\":0";
            }
            sqlite3_finalize(stmt);
        }
        
        json << "}";
        return json.str();
    }

    // NEW: Get database info for console display
    string getConsoleData() {
        if (!db) return "Database not connected";
        
        stringstream console;
        
        console << "+----------------------------------------------+" << endl;
        console << "            FUZZING DATABASE CONSOLE            " << endl;
        console << "+----------------------------------------------+" << endl;
        console << endl;
        
        // Recent crashes
        console << "?? RECENT CRASHES (Last 10):" << endl;
        console << "+---------------------------------------------------------+" << endl;
        console << "   ID        Timestamp        Iteration      Crash Type    " << endl;
        console << "+------+--------------------+------------+---------------- " << endl;
        
        sqlite3_stmt* stmt;
        const char* query = "SELECT id, timestamp, iteration, crash_type FROM crashes ORDER BY id DESC LIMIT 10";
        
        if (sqlite3_prepare_v2(db, query, -1, &stmt, nullptr) == SQLITE_OK) {
            while (sqlite3_step(stmt) == SQLITE_ROW) {
                int id = sqlite3_column_int(stmt, 0);
                const char* timestamp = (const char*)sqlite3_column_text(stmt, 1);
                int iteration = sqlite3_column_int(stmt, 2);
                const char* crash_type = (const char*)sqlite3_column_text(stmt, 3);
                
                // Format timestamp to be shorter
                string time_str = timestamp ? timestamp : "N/A";
                if (time_str.length() > 16) time_str = time_str.substr(11, 8); // Show only time
                
                console << "  " << setw(4) << id << "   " 
                       << setw(18) << time_str << "   "
                       << setw(10) << iteration << "   "
                       << setw(14) << (crash_type ? crash_type : "Unknown") << "  " << endl;
            }
            sqlite3_finalize(stmt);
        }
        console << "+---------------------------------------------------------+" << endl;
        console << endl;
        
        // Statistics
        console << "?? STATISTICS:" << endl;
        console << "--------------------------------------------" << endl;
        
        query = "SELECT COUNT(*) as total_crashes, "
                "MAX(iteration) as last_iteration, "
                "COUNT(DISTINCT crash_type) as unique_crash_types, "
                "MAX(timestamp) as last_crash_time "
                "FROM crashes";
        
        if (sqlite3_prepare_v2(db, query, -1, &stmt, nullptr) == SQLITE_OK) {
            if (sqlite3_step(stmt) == SQLITE_ROW) {
                int total_crashes = sqlite3_column_int(stmt, 0);
                int last_iteration = sqlite3_column_int(stmt, 1);
                int unique_types = sqlite3_column_int(stmt, 2);
                const char* last_crash = (const char*)sqlite3_column_text(stmt, 3);
                
                console << "  Total Crashes:    " << setw(8) << total_crashes << endl;
                console << "  Last Iteration:   " << setw(8) << last_iteration << endl;
                console << "  Unique Types:     " << setw(8) << unique_types << endl;
                console << "  Last Crash:       " << (last_crash ? last_crash : "Never") << endl;
            }
            sqlite3_finalize(stmt);
        }
        
        // Fuzzing sessions
        console << endl;
        console << "?? RECENT SESSIONS:" << endl;
        console << "--------------------------------------------" << endl;
        
        query = "SELECT id, start_time, total_iterations, total_crashes, execution_rate FROM sessions ORDER BY id DESC LIMIT 3";
        
        if (sqlite3_prepare_v2(db, query, -1, &stmt, nullptr) == SQLITE_OK) {
            while (sqlite3_step(stmt) == SQLITE_ROW) {
                int session_id = sqlite3_column_int(stmt, 0);
                const char* start_time = (const char*)sqlite3_column_text(stmt, 1);
                int iterations = sqlite3_column_int(stmt, 2);
                int crashes = sqlite3_column_int(stmt, 3);
                double rate = sqlite3_column_double(stmt, 4);
                
                console << "Session " << session_id << ": " 
                       << iterations << " iterations, " 
                       << crashes << " crashes, " 
                       << fixed << setprecision(2) << rate << "/s" << endl;
            }
            sqlite3_finalize(stmt);
        }
        
        console << endl;
        console << "Last updated: " << getCurrentTimestamp() << endl;
        
        return console.str();
    }

private:
    string getCurrentTimestamp() {
        auto now = chrono::system_clock::now();
        time_t time = chrono::system_clock::to_time_t(now);
        char buffer[80];
        ctime_s(buffer, sizeof(buffer), &time);
        string str(buffer);
        return str.substr(0, str.length() - 1); // Remove newline
    }
};

// ================================================
// FILE UPLOAD MANAGER
// ================================================

class FileUploadManager {
private:
    string uploadDir;

public:
    FileUploadManager(const string& dir) : uploadDir(dir) {
        // Create upload directory if it doesn't exist
        _mkdir(uploadDir.c_str());
    }

    string saveUploadedFile(const vector<char>& data, const string& filename) {
        string filePath = uploadDir + "/" + filename;
        
        ofstream file(filePath, ios::binary);
        if (!file) {
            return "";
        }
        
        file.write(data.data(), data.size());
        file.close();
        
        return filePath;
    }

    bool createUploadDir() {
        return _mkdir(uploadDir.c_str()) == 0 || errno == EEXIST;
    }
};

// ================================================
// HTTP REQUEST PARSER
// ================================================

class HttpRequestParser {
public:
    static map<string, string> parseMultipartFormData(const string& body, const string& boundary) {
        map<string, string> result;
        size_t pos = 0;
        
        while (pos < body.length()) {
            // Find boundary
            size_t boundaryStart = body.find("--" + boundary, pos);
            if (boundaryStart == string::npos) break;
            
            // Find headers
            size_t headersStart = boundaryStart + boundary.length() + 2;
            size_t headersEnd = body.find("\r\n\r\n", headersStart);
            if (headersEnd == string::npos) break;
            
            // Find data end (next boundary)
            size_t dataStart = headersEnd + 4;
            size_t dataEnd = body.find("--" + boundary, dataStart);
            if (dataEnd == string::npos) break;
            
            // Extract filename from headers
            string headers = body.substr(headersStart, headersEnd - headersStart);
            size_t namePos = headers.find("name=\"");
            if (namePos != string::npos) {
                size_t nameStart = namePos + 6;
                size_t nameEnd = headers.find("\"", nameStart);
                string fieldName = headers.substr(nameStart, nameEnd - nameStart);
                
                // Extract file data
                string fileData = body.substr(dataStart, dataEnd - dataStart - 2); // Remove \r\n before boundary
                result[fieldName] = fileData;
            }
            
            pos = dataEnd;
        }
        
        return result;
    }
};

// ================================================
// FUZZER MANAGER
// ================================================

class FuzzerManager {
private:
    atomic<bool> running{false};
    PROCESS_INFORMATION pi;

public:
    bool startFuzzing(const string& sumatraPath, int iterations) {
        if (running) return false;
        
        string command = "fuzzer.exe \"" + sumatraPath + "\" " + to_string(iterations);
        
        STARTUPINFOA si;
        ZeroMemory(&si, sizeof(si));
        si.cb = sizeof(si);
        ZeroMemory(&pi, sizeof(pi));
        
        // Create process
        if (!CreateProcessA(NULL, (LPSTR)command.c_str(), NULL, NULL, FALSE, 
                           CREATE_NO_WINDOW, NULL, NULL, &si, &pi)) {
            cerr << "[SERVER] CreateProcess failed: " << GetLastError() << endl;
            return false;
        }
        
        running = true;
        cout << "[SERVER] Fuzzer started with PID: " << pi.dwProcessId << endl;
        return true;
    }

    bool stopFuzzing() {
        if (!running) return false;
        
        TerminateProcess(pi.hProcess, 0);
        WaitForSingleObject(pi.hProcess, 5000);
        
        CloseHandle(pi.hProcess);
        CloseHandle(pi.hThread);
        
        running = false;
        cout << "[SERVER] Fuzzer stopped" << endl;
        return true;
    }

    bool isRunning() {
        if (!running) return false;
        
        DWORD exitCode;
        if (GetExitCodeProcess(pi.hProcess, &exitCode)) {
            if (exitCode != STILL_ACTIVE) {
                running = false;
                CloseHandle(pi.hProcess);
                CloseHandle(pi.hThread);
                return false;
            }
        }
        return true;
    }
};

// ================================================
// HTTP SERVER
// ================================================

class HttpServer {
private:
    SOCKET serverSocket;
    Config config;
    DatabaseManager dbManager;
    FuzzerManager fuzzerManager;
    FileUploadManager uploadManager;

    string readFile(const string& path) {
        ifstream file(path, ios::binary);
        if (!file) return "";
        stringstream buffer;
        buffer << file.rdbuf();
        return buffer.str();
    }

    string getMimeType(const string& path) {
        if (path.find(".html") != string::npos) return "text/html";
        if (path.find(".css") != string::npos) return "text/css";
        if (path.find(".js") != string::npos) return "application/javascript";
        if (path.find(".json") != string::npos) return "application/json";
        return "text/plain";
    }

    void sendResponse(SOCKET client, const string& content, const string& mime = "text/html", int code = 200) {
        stringstream response;
        response << "HTTP/1.1 " << code << " OK\r\n";
        response << "Content-Type: " << mime << "\r\n";
        response << "Content-Length: " << content.length() << "\r\n";
        response << "Access-Control-Allow-Origin: *\r\n";
        response << "Connection: close\r\n\r\n";
        response << content;

        string responseStr = response.str();
        send(client, responseStr.c_str(), responseStr.length(), 0);
    }

    void sendJSON(SOCKET client, const string& json) {
        sendResponse(client, json, "application/json");
    }

    // NEW: Handle file upload
    void handleFileUpload(SOCKET client, const string& body, const string& contentType) {
        cout << "[SERVER] Handling file upload..." << endl;
        
        // Extract boundary from content type
        size_t boundaryPos = contentType.find("boundary=");
        if (boundaryPos == string::npos) {
            sendJSON(client, "{\"success\":false,\"error\":\"No boundary in content type\"}");
            return;
        }
        
        string boundary = contentType.substr(boundaryPos + 9); // "boundary=" length is 9
        
        // Parse multipart form data
        auto formData = HttpRequestParser::parseMultipartFormData(body, boundary);
        
        int uploadedCount = 0;
        vector<string> uploadedFiles;
        
        for (const auto& pair : formData) {
            if (pair.first == "seedFiles" && !pair.second.empty()) {
                // Generate unique filename
                string filename = "uploaded_" + to_string(time(nullptr)) + "_" + to_string(uploadedCount) + ".bin";
                string filePath = uploadManager.saveUploadedFile(
                    vector<char>(pair.second.begin(), pair.second.end()), 
                    filename
                );
                
                if (!filePath.empty()) {
                    uploadedCount++;
                    uploadedFiles.push_back(filename);
                    cout << "[SERVER] Saved uploaded file: " << filename << " (" << pair.second.size() << " bytes)" << endl;
                }
            }
        }
        
        if (uploadedCount > 0) {
            stringstream json;
            json << "{\"success\":true,\"uploaded\":" << uploadedCount << ",\"files\":[";
            for (size_t i = 0; i < uploadedFiles.size(); ++i) {
                if (i > 0) json << ",";
                json << "\"" << uploadedFiles[i] << "\"";
            }
            json << "]}";
            sendJSON(client, json.str());
        } else {
            sendJSON(client, "{\"success\":false,\"error\":\"No files were saved\"}");
        }
    }

    void handleApiRequest(SOCKET client, const string& path, const string& query, const string& body = "", const string& contentType = "") {
        cout << "[SERVER] API Request: " << path << "?" << query << endl;

        if (path == "/api/start") {
            // Parse parameters
            int iterations = 1000;
            size_t iterPos = query.find("iterations=");
            if (iterPos != string::npos) {
                iterations = stoi(query.substr(iterPos + 11));
            }

            if (fuzzerManager.startFuzzing(config.sumatraPath, iterations)) {
                sendJSON(client, "{\"status\":\"started\",\"iterations\":" + to_string(iterations) + "}");
            } else {
                sendJSON(client, "{\"status\":\"error\",\"message\":\"Failed to start fuzzer\"}");
            }
        }
        else if (path == "/api/stop") {
            if (fuzzerManager.stopFuzzing()) {
                sendJSON(client, "{\"status\":\"stopped\"}");
            } else {
                sendJSON(client, "{\"status\":\"error\",\"message\":\"Fuzzer not running\"}");
            }
        }
        else if (path == "/api/status") {
            stringstream json;
            json << "{";
            json << "\"running\":" << (fuzzerManager.isRunning() ? "true" : "false") << ",";
            json << "\"database_connected\":true";
            json << "}";
            sendJSON(client, json.str());
        }
        else if (path == "/api/crashes") {
            sendJSON(client, dbManager.getCrashesJSON());
        }
        else if (path == "/api/stats") {
            sendJSON(client, dbManager.getStatsJSON());
        }
        // NEW: Console data endpoint
        else if (path == "/api/console") {
            string consoleData = dbManager.getConsoleData();
            stringstream json;
            json << "{\"data\":\"";
            // Escape JSON string
            for (char c : consoleData) {
                if (c == '\n') json << "\\n";
                else if (c == '\"') json << "\\\"";
                else if (c == '\\') json << "\\\\";
                else json << c;
            }
            json << "\"}";
            sendJSON(client, json.str());
        }
        // NEW: File upload endpoint
        else if (path == "/api/upload" && !body.empty()) {
            handleFileUpload(client, body, contentType);
        }
        else {
            sendJSON(client, "{\"error\":\"Unknown API endpoint\"}");
        }
    }

    void handleStaticFile(SOCKET client, const string& path) {
        string filePath = config.webRoot + path;
        if (filePath.back() == '/') filePath += "index.html";

        string content = readFile(filePath);
        if (!content.empty()) {
            sendResponse(client, content, getMimeType(filePath));
        } else {
            sendResponse(client, "<h1>404 Not Found</h1>", "text/html", 404);
        }
    }

public:
    HttpServer(const Config& cfg) : config(cfg), dbManager(cfg.databasePath), uploadManager(cfg.uploadDir) {}
    
    ~HttpServer() {
        stop();
    }

    bool start() {
        // Initialize Winsock
        WSADATA wsaData;
        if (WSAStartup(MAKEWORD(2, 2), &wsaData) != 0) {
            cerr << "[SERVER] Winsock initialization failed" << endl;
            return false;
        }

        // Create socket
        serverSocket = socket(AF_INET, SOCK_STREAM, IPPROTO_TCP);
        if (serverSocket == INVALID_SOCKET) {
            cerr << "[SERVER] Socket creation failed" << endl;
            WSACleanup();
            return false;
        }

        // Bind socket
        sockaddr_in serverAddr;
        serverAddr.sin_family = AF_INET;
        serverAddr.sin_addr.s_addr = INADDR_ANY;
        serverAddr.sin_port = htons(config.port);

        if (bind(serverSocket, (sockaddr*)&serverAddr, sizeof(serverAddr)) == SOCKET_ERROR) {
            cerr << "[SERVER] Bind failed: " << WSAGetLastError() << endl;
            closesocket(serverSocket);
            WSACleanup();
            return false;
        }

        // Listen
        if (listen(serverSocket, 10) == SOCKET_ERROR) {
            cerr << "[SERVER] Listen failed" << endl;
            closesocket(serverSocket);
            WSACleanup();
            return false;
        }

        // Create upload directory
        uploadManager.createUploadDir();

        // Connect to database
        if (!dbManager.connect()) {
            cerr << "[SERVER] Database connection failed" << endl;
        }

        cout << "[SERVER] HTTP server running on port " << config.port << endl;
        cout << "[SERVER] Web root: " << config.webRoot << endl;
        cout << "[SERVER] Upload directory: " << config.uploadDir << endl;
        cout << "[SERVER] Open http://localhost:" << config.port << " in your browser" << endl;

        return true;
    }

    void run() {
        while (true) {
            SOCKET client = accept(serverSocket, NULL, NULL);
            if (client == INVALID_SOCKET) {
                cerr << "[SERVER] Accept failed" << endl;
                continue;
            }

            // Handle client in a simple way (no threading for simplicity)
            char buffer[8192]; // Increased buffer size for file uploads
            int bytesReceived = recv(client, buffer, sizeof(buffer) - 1, 0);
            
            if (bytesReceived > 0) {
                buffer[bytesReceived] = '\0';
                string request(buffer);
                
                // Parse request
                size_t methodEnd = request.find(' ');
                size_t pathEnd = request.find(' ', methodEnd + 1);
                
                if (methodEnd != string::npos && pathEnd != string::npos) {
                    string method = request.substr(0, methodEnd);
                    string fullPath = request.substr(methodEnd + 1, pathEnd - methodEnd - 1);
                    
                    // Extract path and query
                    size_t queryStart = fullPath.find('?');
                    string path = (queryStart != string::npos) ? fullPath.substr(0, queryStart) : fullPath;
                    string query = (queryStart != string::npos) ? fullPath.substr(queryStart + 1) : "";
                    
                    // Extract content type and body for POST requests
                    string contentType = "";
                    string body = "";
                    
                    if (method == "POST") {
                        size_t headerEnd = request.find("\r\n\r\n");
                        if (headerEnd != string::npos) {
                            body = request.substr(headerEnd + 4);
                            
                            // Extract content type
                            size_t ctPos = request.find("Content-Type:");
                            if (ctPos != string::npos) {
                                size_t ctEnd = request.find("\r\n", ctPos);
                                contentType = request.substr(ctPos + 13, ctEnd - ctPos - 13);
                                // Trim whitespace
                                contentType.erase(0, contentType.find_first_not_of(" \t"));
                                contentType.erase(contentType.find_last_not_of(" \t") + 1);
                            }
                        }
                    }
                    
                    if (path.find("/api/") == 0) {
                        handleApiRequest(client, path, query, body, contentType);
                    } else {
                        handleStaticFile(client, path);
                    }
                }
            }
            
            closesocket(client);
        }
    }

    void stop() {
        fuzzerManager.stopFuzzing();
        if (serverSocket != INVALID_SOCKET) {
            closesocket(serverSocket);
            serverSocket = INVALID_SOCKET;
        }
        WSACleanup();
    }
};

// ================================================
// MAIN
// ================================================

int main() {
    cout << "============================================" << endl;
    cout << "FUZZER WEB SERVER - C++ Backend - ENHANCED" << endl;
    cout << "============================================" << endl;

    Config config;
    config.port = 8080;
    config.webRoot = ".";
    config.fuzzerPath = "fuzzer.exe";
    config.sumatraPath = "SumatraPDF.exe";
    config.databasePath = "outputs/fuzzing.db";
    config.uploadDir = "inputs/uploaded";

    HttpServer server(config);
    
    if (!server.start()) {
        cerr << "[SERVER] Failed to start server" << endl;
        return 1;
    }

    cout << "[SERVER] Press Ctrl+C to stop the server" << endl;
    
    try {
        server.run();
    } catch (...) {
        server.stop();
    }

    return 0;
}
