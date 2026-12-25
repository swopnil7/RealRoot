package com.swopnil7.realroot;

interface IUserService {
    void destroy() = 16777114;
    int getUid() = 1;
    String execCommand(String command) = 2;
    boolean writeBinaryFile(in byte[] data, String destPath) = 3;
    boolean startProcess(String sessionId, String command) = 4;
    String readProcessOutput(String sessionId) = 5;
    boolean isProcessRunning(String sessionId) = 6;
    int getProcessExitCode(String sessionId) = 7;
    void killProcess(String sessionId) = 8;
    boolean replaceBinaryFile(in byte[] data, String destPath) = 9;
}
