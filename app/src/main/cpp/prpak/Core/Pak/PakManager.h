#pragma once
#include "../Misc/Compression.h"
#include "Structure.h"

class PakManager
{
private:
	/*Vars*/
	FILE* _PakFileHandle = NULL;
	PakInfo* _info = NULL;
	long long PakFileSize = NULL;
	C_Array<unsigned int> HeaderKeys;

	GameID Game_ID = GameID::NONE;

	/*Funcs*/
	int DecryptIndexData(C_Array<uint8_t>* IndexData);
	int GetIndexAES_Key(C_Array<uint8_t>* GeneratedKey, C_Array<uint8_t>* GeneratedIV);
	int GetPakEncryptionData();
	int InitCompressionDictionary(C_Array<PakFileInfo>* PakEntries, PakIndexHeader* _IndexHeader);

	int DecryptBlockSP(C_Array<uint8_t>* _Block);
	int DecryptBlockSM4(PakFileInfo* _FileInfo, C_Array<uint8_t>* _Block);
	int DecryptBlockDYN(PakFileInfo* _FileInfo, C_Array<uint8_t>* _Block);
	int DecryptBlock_LM(PakFileInfo* _FileInfo, size_t FilePos, C_Array<uint8_t>* pMemory);

public:
	PakManager();
	~PakManager();

	// Baca dari file .pak. Fail-closed: buffer NULL, handle NULL, offset
	// negatif, atau offset di luar file langsung return 0 (tidak ada byte
	// dibaca) — pemanggil sudah membandingkan jumlah byte yang dibaca
	// dengan yang diminta, jadi ini jadi error bersih, bukan segfault
	// (fread ke NULL) atau baca dari posisi yang salah (fseek negatif
	// gagal lalu fread baca dari posisi lama).
	size_t Read(int64_t Offset, void* _Buffer, size_t size) {
		if (!_Buffer || !_PakFileHandle || Offset < 0 || size == 0) return 0;
		if (Offset >= PakFileSize) return 0;
		return Utils::IO::Read_File(_PakFileHandle, Offset, _Buffer, size);
	}
	PakInfo* GetPakFileInfo() {return _info;}
	GameID& GetGameID() {return Game_ID;}
	long long GetSize() {return PakFileSize;}


	int Setup(FILE* _PakFile);
	int ValidateIndexHash(C_Array<uint8_t>* IndexData);

	int InitIndexInfo();
	int GetIndexData(C_Array<uint8_t>* IndexData);
	InternalEncryptionFlags GetBlockEncryptionMethod(PakEntry* _FileInfo);
	int DecryptBlock(PakFileInfo* _FileInfo, C_Array<uint8_t>* Block);
	int DecryptBlockPH2(PakFileInfo* _FileInfo, size_t FilePos, C_Array<uint8_t>* pMemory);
	void GetBlockIndices(PakEntry* _entry, C_Array<int>* RetIds, bool bInvert);

	// outSize (boleh NULL): ukuran text section dalam byte, supaya
	// pemanggil bisa membatasi jalan parse-nya ke dalam buffer — tanpa
	// ini, text section korup / format versi baru bisa bikin parse jalan
	// melewati akhir buffer (heap OOB read -> SIGSEGV).
	uint8_t* GetTextSection(uint8_t* TextSectionStart, C_Array<uint8_t>* pIndexData,
	                        size_t* outSize = nullptr);
	int64_t GetIndexEntries(C_Array<PakFileInfo>* PakEntries, PakIndexHeader* _IndexHeader, size_t indexDataSize = (size_t)-1);
};
