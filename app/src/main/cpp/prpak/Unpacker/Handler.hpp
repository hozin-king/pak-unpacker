#pragma once

class Handler
{
private:
	C_Array<uint8_t> CompressedMemory;
	C_Array<uint8_t> UnCompressedMemory;
	C_Array<uint8_t>* pIndexData;
	PakManager* _PakManager = NULL;
	PakIndexHeader* _IndexHeader = NULL;
private:
	int HandleCompressedEntry(PakFileInfo* _FileInfo, PakCompressedBlock* Block, size_t _EntryPos);
	int HandleNonCompressedEntry(PakFileInfo* _FileInfo);
	int ReadVerifyEntryContent(PakEntry* _entry, C_Array<uint8_t>* _ContentBuffer);
	int GetEntryFullPath(PakFileInfo* _EntryInfo, EntryDirInfo* _DIRinfo, C_Array<char>* OutEntryPath);
	int SaveDataToDisk(FILE* OutFile, C_Array<uint8_t>* Buffer);
	void LogEntry(PakFileInfo* _EntryInfo);

public:
	Handler(PakManager* In_PakManager, PakIndexHeader* In_IndexHeader, C_Array<uint8_t>* In_pIndexData)
		: _PakManager(In_PakManager), _IndexHeader(In_IndexHeader), pIndexData(In_pIndexData)
	{
		CompressedMemory.reserve(Offsets::MaxBlockDataSize);
		UnCompressedMemory.reserve(Offsets::MaxBlockDataSize);
	}
	~Handler()
	{
		CompressedMemory.clear(); UnCompressedMemory.clear();
		_PakManager = NULL; _IndexHeader = NULL;
	}

	int HandleEntry(PakFileInfo* _FileInfo);
	int HandleEntryEx(FILE* OutFile, PakFileInfo* _FileInfo);
	int HandleDataSection(C_Array<PakFileInfo>* _FileMetaList);
	int HandleTextSection(uint8_t* TextSection, C_Array<PakFileInfo>* _FileMetaList, size_t TextSectionSize);
};



int Handler::HandleDataSection(C_Array<PakFileInfo>* _FileMetaList)
{
	int ProcessedCount = 0;
	C_Array<char> TempFileName;				TempFileName.reserve(512);
	for (size_t DataIndex = 0; DataIndex < _FileMetaList->size(); DataIndex++)
	{
		auto _FileInfo = &_FileMetaList->data()[DataIndex];
		_FileInfo->FileMeta.DataIndex = DataIndex;

		if (GetEntryFullPath(_FileInfo, NULL, &TempFileName) != 1)
		{
			PRINT(PrintType_ERROR, "Failed to Get Entry Path, [%u](%u)",
				_FileInfo->FileMeta.DataIndex, _FileInfo->FileMeta.NameLength);
			continue;
		}
		_FileInfo->FileMeta.Name = TempFileName.data();

		LogEntry(_FileInfo);

		auto EntryHandleStatus = HandleEntry(_FileInfo);
		if (EntryHandleStatus != 1)
		{
			PRINT(PrintType_ERROR, "Failed to Handle File, Status: %04d, Name: %s\n", EntryHandleStatus, _FileInfo->FileMeta.Name);
			continue;
		}
		++ProcessedCount;
	}
	TempFileName.clear();
	return ProcessedCount;
}


int Handler::HandleTextSection(uint8_t* TextSection, C_Array<PakFileInfo>* _FileMetaList, size_t TextSectionSize)
{

	int ProcessedCount = 0;
	C_Array<char> TempFileName;				TempFileName.reserve(512);

	// Text section dibatasi ukurannya: tanpa batas, record korup / layout
	// versi baru bikin parse jalan melewati akhir buffer (heap OOB read
	// -> SIGSEGV). Setiap Parse dibatasi sisa byte, dan berhenti begitu
	// posisi melewati batas.
	if (TextSectionSize < sizeof(uint64_t)) return 0;
	auto TotalDirCount = Utils::Memory::ReadBuffer<uint64_t>(TextSection + 0x00); TextSection += sizeof(TotalDirCount);
	const int64_t TextBodySize = (int64_t)TextSectionSize - (int64_t)sizeof(uint64_t);

	FileData _DataFileinfo; EntryDirInfo _DIRinfo = {};
	int64_t DirCurrentIndex = 0, CurrentFileInfoPos = 0;
	int64_t CurrDirBlockSize = 0;

	while (DirCurrentIndex++ < TotalDirCount)
	{
		size_t remaining = CurrentFileInfoPos < TextBodySize ? (size_t)(TextBodySize - CurrentFileInfoPos) : 0;
		if (remaining < sizeof(int32_t)) break;
		CurrDirBlockSize = _DIRinfo.Parse(TextSection + CurrentFileInfoPos, remaining);
		if (CurrDirBlockSize <= 0 || CurrDirBlockSize > (int64_t)remaining)
		{
			PRINT(PrintType_ERROR, "Pak DIR Info Parsing Failed,Index: %04lld, Status: %02lld\n", DirCurrentIndex, CurrDirBlockSize);
			break;
		}
		CurrentFileInfoPos += CurrDirBlockSize;
		if (_DIRinfo.FileCount < 0) break;

		for (size_t FileIndex = 0; FileIndex < _DIRinfo.FileCount; FileIndex++)
		{

			remaining = CurrentFileInfoPos < TextBodySize ? (size_t)(TextBodySize - CurrentFileInfoPos) : 0;
			if (remaining < sizeof(int32_t)) break;
			CurrDirBlockSize = _DataFileinfo.Parse(TextSection + CurrentFileInfoPos, &_PakManager->GetPakFileInfo()->Header, remaining);
			if (CurrDirBlockSize <= 0 || CurrDirBlockSize > (int64_t)remaining)
			{
				PRINT(PrintType_ERROR, "Pak Entry Meta Info Parsing Failed, Index: %04u, Status: %02lld\n", FileIndex, CurrDirBlockSize);
				break;
			}
			CurrentFileInfoPos += CurrDirBlockSize;


			// Off-by-one: DataIndex == NumEntries lolos cek ">" lalu
			// data()[NumEntries] baca satu elemen melewati akhir array.
			if (_DataFileinfo.DataIndex < 0 ||
				(uint32_t)_DataFileinfo.DataIndex >= _IndexHeader->NumEntries)
			{
				PRINT(PrintType_ERROR, "Invalid Data Index, Index %02d, FilePath: %s\n", _DataFileinfo.DataIndex, TempFileName.data());
				continue;
			}

			auto _FileInfo = &_FileMetaList->data()[_DataFileinfo.DataIndex];
			_FileInfo->FileMeta = _DataFileinfo;

			if (GetEntryFullPath(_FileInfo, &_DIRinfo, &TempFileName) != 1)
			{
				PRINT(PrintType_ERROR, "Failed to Get Entry Path, [%u](%u)",
					_FileInfo->FileMeta.DataIndex, _FileInfo->FileMeta.NameLength);
				continue;
			}
			_FileInfo->FileMeta.Name = TempFileName.data();

			LogEntry(_FileInfo);

			auto EntryHandleStatus = HandleEntry(_FileInfo);
			if (EntryHandleStatus != 1)
			{
				PRINT(PrintType_ERROR, "Failed to Handle File, Status: %04d, Name: %s\n", EntryHandleStatus, _FileInfo->FileMeta.Name);
				continue;
			}
			++ProcessedCount;
		}
	}
	TempFileName.clear();
	return ProcessedCount;
}


int Handler::HandleEntry(PakFileInfo* _FileInfo)
{
	auto OutFile = Utils::IO::_CreateFile(_FileInfo->FileMeta.Name, "wb", '/');
	if (!OutFile)
	{
		PRINT(PrintType_ERROR, "Failed to Create Pak Entry File");
		return -1;
	}

	auto RetStatus = HandleEntryEx(OutFile, _FileInfo);

	Utils::IO::_CloseFile(OutFile);
	return RetStatus;
}


int Handler::HandleEntryEx(FILE* OutFile, PakFileInfo* _FileInfo)
{
	int _verifyStatus = ReadVerifyEntryContent(&_FileInfo->entry, &UnCompressedMemory);
	PakRecordVerify(_FileInfo->FileMeta.Name, _verifyStatus);
	if (_verifyStatus == 0)
	{
		PRINT(PrintType_WARNING, "Content Hash Mismatched, Pak Entry is Corrupted, Output May NOT be Valid,[0x%llX](%llu) - %s",
			_FileInfo->entry.Offset, _FileInfo->entry.CompressedSize, _FileInfo->FileMeta.Name);
	}

	int EntryStatus = 0;
	size_t ProcessedSize = 0;
	if (_FileInfo->entry.CompressionMethod != (int)CompressionFlags::COMPRESS_None)
	{
		static C_Array<int> BlockIndices;
		_PakManager->GetBlockIndices(&_FileInfo->entry, &BlockIndices, true);
		// GetBlockIndices bisa mengembalikan daftar lebih pendek kalau
		// alokasinya gagal: BlockIndices[Indx] di bawah jadi OOB read.
		if ((int)BlockIndices.size() != _FileInfo->entry.CompressionBlocks.size)
		{
			PRINT(PrintType_ERROR, "Block Indices Mismatch, Status: %04d", (int)BlockIndices.size());
			return -1;
		}

		for (int Indx = 0; Indx < _FileInfo->entry.CompressionBlocks.size; Indx++)
		{
			int BlockIndex = BlockIndices[Indx];
			auto EntryBlock = _FileInfo->entry.CompressionBlocks[BlockIndex];

			EntryStatus = HandleCompressedEntry(_FileInfo, &EntryBlock, ProcessedSize);
			if (EntryStatus != 1)
			{
				PRINT(PrintType_ERROR, "Failed To Handle Compressed Block: %04d(%04d)/%04d, Status: %04d", Indx, BlockIndex, _FileInfo->entry.CompressionBlocks.size, EntryStatus);
				
				return EntryStatus;
			}

			EntryStatus = SaveDataToDisk(OutFile, &UnCompressedMemory);
			ProcessedSize += UnCompressedMemory.size();
		}

	}
	else
	{
		EntryStatus = HandleNonCompressedEntry(_FileInfo);
		if (EntryStatus != 1)
		{
			PRINT(PrintType_ERROR, "Failed To Handle NonCompressed Entry, Status: %04d", EntryStatus);
			return EntryStatus;
		}

		EntryStatus = SaveDataToDisk(OutFile, &UnCompressedMemory);
		ProcessedSize += UnCompressedMemory.size();
	}

	if (EntryStatus == 1 && ProcessedSize != _FileInfo->entry.Size)
	{
		PRINT(PrintType_WARNING, "Processed Size != Actual Size Mismatched, Output May NOT be valid, FileName %s", _FileInfo->FileMeta.Name);
	}
	return  EntryStatus;
}

int Handler::HandleCompressedEntry(PakFileInfo* _FileInfo, PakCompressedBlock* Block, size_t _EntryPos)
{
	size_t BlockSize = Block->GetSize();
	if (BlockSize <= 0) return -1;
	size_t BlockReadSize = _FileInfo->entry.bEncrypted == 0x01 ? Utils::Misc::Align(BlockSize, 16) : BlockSize;

	// Blok di luar file (offset/ukuran korup) ditolak sebelum baca.
	int64_t fileSize = _PakManager->GetSize();
	if (Block->CompressedStart < 0 || (uint64_t)Block->CompressedStart >= (uint64_t)fileSize ||
		BlockReadSize > (size_t)(fileSize - Block->CompressedStart))
	{
		PRINT(PrintType_ERROR, "Compressed Block Out of File Bounds, Start: 0x%llx[%u]", Block->CompressedStart, BlockReadSize);
		return -1;
	}

	CompressedMemory.reserve(BlockReadSize); UnCompressedMemory.reserve(_FileInfo->entry.CompressionBlockSize);
	// reserve() gagal diam-diam: data() NULL lalu Read/decompress ke
	// NULL = segfault. Cek dulu.
	if (!CompressedMemory.data() || !UnCompressedMemory.data())
	{
		PRINT(PrintType_ERROR, "Failed To Allocate Block Buffers");
		return -1;
	}

	if (_PakManager->Read(Block->CompressedStart, CompressedMemory.data(), BlockReadSize) != BlockReadSize)
	{
		PRINT(PrintType_ERROR, "Failed To Read Compressed Block, Start: 0x%llx[%u]", Block->CompressedStart, BlockReadSize);
		return -1;
	}
	CompressedMemory.resize(BlockReadSize);

	if (_FileInfo->entry.bEncrypted)
	{
		auto DecBlockStatus = _PakManager->DecryptBlock(_FileInfo, &CompressedMemory);
		if (DecBlockStatus != 1)
		{
			PRINT(PrintType_ERROR, "Entry Block Decryption Failed, Status: %04d", DecBlockStatus);
			return -1;
		}
	}

	CompressedMemory.resize(BlockSize);

	auto UnCompressedBlockSize = _min(_FileInfo->entry.Size - _EntryPos, _FileInfo->entry.CompressionBlockSize);

	UnCompressedMemory.resize(0);
	auto UnCompressStatus = Compression::UncompressMemory(
		(CompressionFlags)_FileInfo->entry.CompressionMethod,
		&CompressedMemory, &UnCompressedMemory,
		UnCompressedBlockSize,
		&_IndexHeader->CompressionDictionary);

	if (UnCompressStatus != 1)
	{
		PRINT(PrintType_ERROR, "Failed to Uncompress(%04d) File, Most Likely Decryption(%04d) Failed, Status: %04d",
			_FileInfo->entry.CompressionMethod, _FileInfo->entry.EncryptionFlag, UnCompressStatus);
		return -1;
	}

	auto DecBlockStatus = _PakManager->DecryptBlockPH2(_FileInfo, _EntryPos, &UnCompressedMemory);
	if (DecBlockStatus != 1)
	{
		PRINT(PrintType_ERROR, "Entry Block PH2-Decryption(%04d) Failed, Status: %04d",
			_FileInfo->entry.EncryptionFlag, DecBlockStatus);
		return -1;
	}

	return 1;
}

int Handler::HandleNonCompressedEntry(PakFileInfo* _FileInfo)
{
	uint64_t EntryStart = _FileInfo->entry.Offset + Offsets::IndexData::NonCompressedFileContent;
	int64_t EntrySize = _FileInfo->entry.Size;
	if (EntrySize <= 0) return 1;

	if (UnCompressedMemory.size() != EntrySize)
	{
		PRINT(PrintType_ERROR, "Failed To Read Non-Compressed Entry, Start: 0x%llX(%llu)", EntryStart, EntrySize);
		return -1;
	}

	if (_FileInfo->entry.bEncrypted)
	{
		auto DecBlockStatus = _PakManager->DecryptBlock(_FileInfo, &UnCompressedMemory);
		if (DecBlockStatus != 1)
		{
			PRINT(PrintType_ERROR, "Non-Compressed Entry Decryption Failed, Status: %04d", DecBlockStatus);
			return -1;
		}
	}
	return 1;
}


int Handler::ReadVerifyEntryContent(PakEntry* _entry, C_Array<uint8_t>* _ContentBuffer)
{
	_ContentBuffer->resize(0);

	auto EntryStart = _entry->Offset;
	size_t EntrySize = _entry->CompressedSize;

	if (_entry->CompressionMethod == (int)CompressionFlags::COMPRESS_None)
	{
		EntryStart += Offsets::IndexData::NonCompressedFileContent;
		EntrySize = _entry->Size;//just in case
	}
	if (EntrySize <= 0) return true;

	// Validasi terhadap ukuran file SEBELUM reserve: entri korup bisa
	// mengklaim offset/ukuran di luar file; reserve sebesar itu lalu
	// fread ke buffer NULL (malloc gagal) = segfault.
	int64_t fileSize = _PakManager->GetSize();
	if (EntryStart < 0 || (uint64_t)EntryStart >= (uint64_t)fileSize ||
		EntrySize > (size_t)(fileSize - EntryStart))
		return -1;/*Out of File Bounds*/

	_ContentBuffer->reserve(EntrySize);
	if (!_ContentBuffer->data() ||
		_PakManager->Read(EntryStart, _ContentBuffer->data(), EntrySize) != EntrySize) return -1;/*Read Failure*/
	_ContentBuffer->resize(EntrySize);

	// Patch 6 (see README-PATCHES.md): the index Hash is the SHA-1 of the
	// STORED bytes (verified 456/457 on the known-good 4.6.0 pak), so the
	// comparison runs for compressed entries too - upstream skipped it.

	return Utils::Misc::CMPHash_SHA1(_ContentBuffer, _entry->Hash);
}


int Handler::GetEntryFullPath(PakFileInfo* _EntryInfo, EntryDirInfo* _DIRinfo, C_Array<char>* OutEntryPath)
{
	if (!_EntryInfo || !OutEntryPath) return -1;

	if (_EntryInfo->FileMeta.NameLength <= 0)
	{
		PRINT(PrintType_ERROR, "Invalid Entry NameLen: %02d", _EntryInfo->FileMeta.NameLength);
		return -1;
	}

	snprintf(OutEntryPath->data(), OutEntryPath->capacity(), "%s%s%s",
		_IndexHeader->bIsMiniPak ? _IndexHeader->MountPoint : "",
		(_DIRinfo && _DIRinfo->NameLength > 0) ? _DIRinfo->Name : "",
		_EntryInfo->FileMeta.Name);

	return 1;
}

int Handler::SaveDataToDisk(FILE* OutFile, C_Array<uint8_t>* Buffer)
{
	auto WrittenSize = Utils::IO::Write_File(OutFile, Buffer->data(), Buffer->size());
	if (WrittenSize != Buffer->size())
	{
		PRINT(PrintType_ERROR, "Failed to Write Complete File, Status: %04u != %04u", WrittenSize, Buffer->size());
		return 0x300;
	}
	return 1;
}

void Handler::LogEntry(PakFileInfo* _EntryInfo)
{
	PRINT(PrintType_LOG, "[%04d](%llu) FileName: %s",
		_EntryInfo->FileMeta.DataIndex, _EntryInfo->entry.Size, _EntryInfo->FileMeta.Name);
}
