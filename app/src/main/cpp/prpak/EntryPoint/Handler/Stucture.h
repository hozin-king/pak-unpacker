#pragma once

struct PakLoadData
{
	char* _PakFileName;
	PakManager* _PakManager;
	PakIndexHeader IndexHeader;
	C_Array<uint8_t> IndexData;
	C_Array<PakFileInfo> IndexEntries;
	uint8_t* TextSection;
	// Ukuran text section dalam byte (diisi GetTextSection): pemakaian
	// jalan parse text section harus berhenti di batas ini, bukan jalan
	// terus sampai keluar buffer.
	size_t TextSectionSize;
	PakLoadData(PakManager* In_PakManager = NULL)
		: _PakFileName(NULL), _PakManager(In_PakManager), IndexHeader({}), TextSection(NULL), TextSectionSize(0)
	{ }
	~PakLoadData()
	{
		IndexEntries.clear(); IndexData.clear();
		IndexHeader = {};
	}
};