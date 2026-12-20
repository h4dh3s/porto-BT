op phantom COM

Mission Briefing

As a member of the Digital Forensics & Incident Response (DFIR) Team, you are tasked with analyzing a secured malware sample to uncover its program logic, persistence mechanisms, and the techniques used by the adversary via COM/.NET and the Windows Registry.

Mission

1. Identify the primary functionality of the malware.
2. Analyze the COM/.NET mechanism and GUIDs.
3. Discover the persistence technique.
4. Identify Indicators of Compromise (IoCs).
5. Reconstruct the malware's workflow.
6. Answer all investigation questions based on digital evidence.

1. During execution, the malware initializes the COM Library on the main thread. Based on the imported functions, which DLL provides this function?
ole32.dll

2. Which GUID is used by the binary to instantiate the object containing the data and code to be executed?
dabcd999-1234-4567-89ab-1234567890ff

3. Which .NET Framework feature does the attacker use to bridge calls between .NET classes (managed code) and the native binary (unmanaged code)?
COM Interop

4. Which opcode in the disassembly is responsible for calling the first function from managed code?
FF 50 68

5. Identify the multiplication constant and the addition constant used by the key generation algorithm for the decryption routine.
7, 42h

6. Which opcode in the disassembly is responsible for calling the decryption logic from managed code?
ff 50 58

7. Which Win32 API is used by the binary to resolve the killswitch domain name?
getaddrinfo

8. Which network-related API is used by the binary to retrieve information about each shared resource on a server?
NetShareEnum

9. Which opcode is responsible for executing the decrypted payload?
ff 50 60

10. What is the killswitch domain name that the malware attempts to resolve?
k1v7-echosim.net
