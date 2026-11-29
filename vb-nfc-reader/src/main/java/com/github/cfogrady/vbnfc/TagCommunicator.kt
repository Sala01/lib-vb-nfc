package com.github.cfogrady.vbnfc

import android.nfc.tech.NfcA
import android.util.Log
import com.github.cfogrady.vbnfc.be.BENfcDataTranslator
import com.github.cfogrady.vbnfc.data.DeviceType
import com.github.cfogrady.vbnfc.data.NfcCharacter
import com.github.cfogrady.vbnfc.data.NfcHeader
import com.github.cfogrady.vbnfc.vb.SpecialMission
import com.github.cfogrady.vbnfc.vb.VBNfcCharacter
import com.github.cfogrady.vbnfc.vb.VBNfcDataTranslator
import java.nio.ByteOrder
import kotlin.experimental.and
import kotlin.experimental.or

class TagCommunicator(
    private val nfcData: NfcA,
    private val checksumCalculator: ChecksumCalculator,
    private val nfcDataTranslatorFactory: NfcDataTranslatorFactory,
    ) {

    companion object {
        const val TAG = "VBNfcHandler"
        const val HEADER_PAGE: Byte = 0x04
        const val NFC_PASSWORD_COMMAND: Byte = 0x1b
        const val NFC_READ_COMMAND: Byte = 0x30
        const val NFC_WRITE_COMMAND: Byte = 0xA2.toByte()

        // status is a combination of bit flags
        const val STATUS_READY_FLAG: Byte = 0b00000001
        const val STATUS_DIM_READY_FLAG: Byte = 0b00000010
        const val STATUS_AVATAR_ACTIVE_FLAG: Byte = 0b00000100
        const val STATUS_SPOT_FLAG: Byte = 0b00001000

        const val STATUS_IDLE: Byte = 0
        val STATUS_DIM_IS_READY = STATUS_READY_FLAG or STATUS_DIM_READY_FLAG

        const val OPERATION_IDLE: Byte = 0
        const val OPERATION_READY: Byte = 1
        const val OPERATION_TRANSFERRED_TO_APP: Byte = 2
        const val OPERATION_CHECK_DIM: Byte = 3
        const val OPERATION_TRANSFERED_TO_DEVICE: Byte = 4
        const val START_DATA_PAGE = 8
        const val LAST_DATA_PAGE = 220 // technically 223, but we read 4 pages at a time.

        const val ZERO_DIM_ID: UShort = 0u

        fun getInstance(nfcData: NfcA, deviceTypeIdSecrets: Map<UShort, CryptographicTransformer>): TagCommunicator {
            val checksumCalculator = ChecksumCalculator()
            val deviceToTranslator = HashMap<UShort, NfcDataTranslator<*>>()
            for (keyValue in deviceTypeIdSecrets) {
                when(keyValue.key) {
                    DeviceType.VitalBraceletBEDeviceType -> {
                        deviceToTranslator[keyValue.key] = BENfcDataTranslator(keyValue.value, checksumCalculator)
                    }
                    DeviceType.VitalSeriesDeviceType -> {
                        deviceToTranslator[keyValue.key] = VBNfcDataTranslator(keyValue.value)
                    }
                    DeviceType.VitalCharactersDeviceType -> {
                        deviceToTranslator[keyValue.key] = VBNfcDataTranslator(keyValue.value)
                    }
                    else -> {
                        throw IllegalArgumentException("DeviceId ${keyValue.key} Provided Without Known Parser")
                    }
                }
            }
            return TagCommunicator(nfcData, checksumCalculator, NfcDataTranslatorFactory(deviceToTranslator))
        }

    }

    /** The steps of an exchange with the bracelet, in the order they happen: where it was when something failed. */
    enum class Step { IDLE, HANDSHAKE, READY, AUTHENTICATING, READING, CONFIRMING, CHECKING_DIM, WRITING, FINISHING, DONE }

    /** The step the exchange is in (or was in when it failed). */
    @Volatile var step: Step = Step.IDLE
        private set(value) {
            field = value
            timelineBuffer.append(' ').append(value.name).append('@').append(android.os.SystemClock.elapsedRealtime() - createdAt).append("ms")
        }
    private val createdAt = android.os.SystemClock.elapsedRealtime()
    private val timelineBuffer = StringBuffer()
    /** The steps the exchange went through and when (milliseconds since this communicator was made), for the reports: " HANDSHAKE@0ms READY@41ms ...". */
    val timeline: String get() = timelineBuffer.toString().trim()
    /** The page being read when the exchange stopped (-1 before any page), and how many reads of pages were answered. */
    @Volatile var lastPage: Int = -1
        private set
    @Volatile var pagesRead: Int = 0
        private set
    /** What the bracelet answered to the password: its bytes in hex, or the exception (text). The upstream library swallowed it; a wrong one only showed later as a checksum. */
    @Volatile var authResult: String? = null
        private set
    /** The first 16 bytes the bracelet gave in the handshake (hex): device type, status, operation, DIM... */
    @Volatile var rawHeader: String? = null
        private set
    /** What the bracelet said about itself in the last handshake (null before it answered): its device type, status flags and operation. */
    @Volatile var deviceTypeId: UShort? = null
        private set
    @Volatile var headerStatus: Byte? = null
        private set
    @Volatile var headerOperation: Byte? = null
        private set

    data class DeviceTranslatorAndHeader(val nfcHeader: NfcHeader, val translator: NfcDataTranslator<*>)

    @OptIn(ExperimentalStdlibApi::class)
    fun receiveCharacter(confirmReceive: (NfcCharacter)->Boolean = {true}): NfcCharacter {
        step = Step.HANDSHAKE
        val translatorAndHeader = fetchDeviceTranslatorAndHeader()
        val header = translatorAndHeader.nfcHeader
        val translator = translatorAndHeader.translator
        Log.i(TAG, "Writing to make ready for operation")
        step = Step.READY
        nfcData.transceive(translator.getOperationCommandBytes(header, OPERATION_READY))
        Log.i(TAG, "Authenticating")

        step = Step.AUTHENTICATING
        passwordAuth(translator.cryptographicTransformer)
        Log.i(TAG, "Reading Character")
        step = Step.READING
        val encryptedCharacterData = readNfcData()
        val decryptedCharacterData = translator.cryptographicTransformer.decryptData(encryptedCharacterData, nfcData.tag.id)
        checksumCalculator.checkChecksums(decryptedCharacterData)
        Log.i(TAG, "Decrypted NFC Data Received: ${decryptedCharacterData.toHexString()}")
        val nfcCharacter = translator.parseNfcCharacter(decryptedCharacterData)
        Log.i(TAG, "Known Character Stats: $nfcCharacter")
        step = Step.CONFIRMING
        if(confirmReceive.invoke(nfcCharacter)) {
            Log.i(TAG, "Signaling operation complete")
            step = Step.FINISHING
            nfcData.transceive(translator.getOperationCommandBytes(header, OPERATION_TRANSFERRED_TO_APP))
        }
        step = Step.DONE
        return nfcCharacter
    }

    @OptIn(ExperimentalStdlibApi::class)
    private fun fetchDeviceTranslatorAndHeader(): DeviceTranslatorAndHeader {
        val readData = nfcData.transceive(byteArrayOf(NFC_READ_COMMAND, HEADER_PAGE))
        Log.i("TagCommunicator", "First 4 Pages: ${FormatPagedBytes(readData)}")
        rawHeader = readData.take(16).joinToString("") { "%02x".format(it) }
        val deviceTypeId = readData.getUInt16(4, ByteOrder.BIG_ENDIAN)
        this.deviceTypeId = deviceTypeId
        val translator = nfcDataTranslatorFactory.getNfcDataTranslator(deviceTypeId)
        val header = translator.parseHeader(readData)
        headerStatus = header.status
        headerOperation = header.operation
        return DeviceTranslatorAndHeader(header, translator)
    }

    private fun readNfcData(): ByteArray {
        val result = ByteArray(((LAST_DATA_PAGE +4)- START_DATA_PAGE) * 4)
        for (page in START_DATA_PAGE..LAST_DATA_PAGE step 4) {
            lastPage = page
            val pages = nfcData.transceive(byteArrayOf(NFC_READ_COMMAND, page.toByte()))
            if (pages.size < 16) {
                throw Exception("Failed to read page: $page")
            }
            pagesRead += 1
            System.arraycopy(pages, 0, result, (page - START_DATA_PAGE)*4, pages.size)
        }
        return result
    }

    fun prepareDIMForCharacter(dimId: UShort) {
        step = Step.HANDSHAKE
        val translatorAndHeader = fetchDeviceTranslatorAndHeader()
        val header = translatorAndHeader.nfcHeader
        val translator = translatorAndHeader.translator
        // set app nonce to device ensure when we send back the character that we are preparing
        // the same device we send to
        step = Step.READY
        nfcData.transceive(translator.getOperationCommandBytes(header, OPERATION_READY))
        // app authenticates, and reads everything, and checks the version
        // The version check is only for the BE when transfering from DIM=0 (pulsemon).
        // This was from the bug when the BE first came out.
        // Check (page 103 [0:1] != 1, 0)
        header.setDimId(dimId)
        step = Step.CHECKING_DIM
        nfcData.transceive(translator.getOperationCommandBytes(header, OPERATION_CHECK_DIM))
        step = Step.DONE
    }

    // sendCharacter sends a character to the device using the nfcDataGenerator function. The
    // default nfcDataGenerator reads the current data of the device and applies the new character
    // data to the read data and prepares that to be sent back to the device. The nfcDataGenerator
    // is a functor which takes in the NfcDataTranslator for the device and the NfcCharacter
    // provided to the sendCharacter method and returns the decrypted byte array data to be sent
    // back to the device.
    @OptIn(ExperimentalStdlibApi::class)
    fun sendCharacter(character: NfcCharacter) {
        Log.i(TAG, "Sending Character: $character")
        step = Step.HANDSHAKE
        val deviceTranslatorAndHeader = fetchDeviceTranslatorAndHeader()
        val translator = deviceTranslatorAndHeader.translator
        val header = deviceTranslatorAndHeader.nfcHeader
        if((header.status and STATUS_DIM_IS_READY != STATUS_DIM_IS_READY) || header.operation != OPERATION_READY) {
            throw IllegalStateException("Device is not ready")
        }
        // ensure the dim id matches the expected
        if (character.dimId != header.getDimId()) {
            throw IllegalArgumentException("Device is ready for DIM ${header.getDimId()}, but attempted to send ${character.dimId}")
        }

        // Check the product and device ids that they match the target.
        // A Vital Series character (VB) also goes to a Vital Characters bracelet (type 3): both are read and written with the same translator (see getInstance), but
        // the character only says it is of the Vital Series, so the upstream check turned those bracelets away.
        val sameKind = character.getMatchingDeviceTypeId() == header.deviceTypeId ||
            (character is VBNfcCharacter && header.deviceTypeId == DeviceType.VitalCharactersDeviceType)
        if (!sameKind) {
            throw IllegalArgumentException("Character doesn't match device type")
        }

        // update the memory data
        step = Step.READY
        nfcData.transceive(translator.getOperationCommandBytes(header, OPERATION_READY))
        step = Step.AUTHENTICATING
        passwordAuth(translator.cryptographicTransformer)

        step = Step.READING
        val currentNfcData = readNfcData()
        var newNfcData = translator.cryptographicTransformer.decryptData(currentNfcData, nfcData.tag.id)
        if(header.deviceTypeId == DeviceType.VitalBraceletBEDeviceType && ZERO_DIM_ID == character.dimId) {
            verifyMinimumFirmware(newNfcData)
        }
        translator.setCharacterInByteArray(character, newNfcData)
        translator.finalizeByteArrayFormat(newNfcData)
        newNfcData = translator.cryptographicTransformer.encryptData(newNfcData, nfcData.tag.id)

        // write nfc data
        step = Step.WRITING
        val pagedData = ConvertToPages(newNfcData)
        for(pageToWriteIdx in 8..<pagedData.size) {
            val pageToWrite = pagedData[pageToWriteIdx]
            nfcData.transceive(byteArrayOf(NFC_WRITE_COMMAND, pageToWriteIdx.toByte(), pageToWrite[0], pageToWrite[1], pageToWrite[2], pageToWrite[3]))
        }


        step = Step.FINISHING
        nfcData.transceive(translator.getOperationCommandBytes(header, OPERATION_TRANSFERED_TO_DEVICE))
        step = Step.DONE
    }

    private fun verifyMinimumFirmware(byteArray: ByteArray) {
        val majorVersion = byteArray[380]
        val minorVersion = byteArray[381]
        if (majorVersion.toInt() == 1 && minorVersion.toInt() == 0) {
            throw IllegalStateException("Device requires upgraded firmware for Dim Id 0 Characters")
        }
    }

    @OptIn(ExperimentalStdlibApi::class)
    fun passwordAuth(cryptographicTransformer: CryptographicTransformer) {
        val tagId = nfcData.tag.id
        Log.i(TAG, "TagId: ${tagId.toHexString()}")
        val password = cryptographicTransformer.createNfcPassword(tagId)
        try {
            val result = nfcData.transceive(byteArrayOf(NFC_PASSWORD_COMMAND, password[0], password[1], password[2], password[3]))
            Log.i(TAG, "PasswordAuth Result: ${result.toHexString()}")
            authResult = result.toHexString() + (if (result.size == 1) " (refused)" else " (accepted)")
            if (result.size == 1) {
                throw AuthenticationException("Authentication failed. Result: ${result.toHexString()}")
            }
        } catch (e: Exception) {
            if (authResult == null) authResult = "exception " + e.javaClass.simpleName + ": " + e.message
            Log.e(TAG, "Exception: ${e.message}")
        }
    }

    // addDataTranslator adds a new data translator to be used with the specified deviceTypeId.
    // This can be used to keep the same general communication protocol, but allows for a different
    // parsing of the data.
    fun addDataTranslator(nfcDataTranslator: NfcDataTranslator<*>, deviceTypeId: UShort) {
        nfcDataTranslatorFactory.addNfcDataTranslator(nfcDataTranslator, deviceTypeId)
    }

    class AuthenticationException(message: String): Exception(message)
}