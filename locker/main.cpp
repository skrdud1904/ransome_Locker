#include <Windows.h>
#include <stdio.h>

// EncryptFile 함수 선언 (locker.cpp에 구현)
BOOL EncryptFile(LPCWSTR path);

int wmain(int argc, wchar_t* argv[]) {
    if (argc != 2) {
        wprintf(L"사용법: %s <파일 경로>\n", argv[0]);
        return 0;
    }

    if (EncryptFile(argv[1])) {
        wprintf(L"[+] Encryption Complete: %s\n", argv[1]);
    }
    else {
        wprintf(L"[-] Encryption Failed!\n");
    }
    return 0;
}
