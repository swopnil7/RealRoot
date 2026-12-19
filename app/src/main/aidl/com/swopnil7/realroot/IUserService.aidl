package com.swopnil7.realroot;

interface IUserService {
    void destroy() = 16777114;
    int getUid() = 1;
    String execCommand(String command) = 2;
    boolean writeBinaryFile(in byte[] data, String destPath) = 3;
}