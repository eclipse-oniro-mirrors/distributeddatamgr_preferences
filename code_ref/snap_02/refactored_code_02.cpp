    int errCode = JSUtils::Convert2NativeValue(env, argv[1], keys);
    PRE_NAPI_ASSERT(env, errCode == napi_ok,
        std::make_shared<ParamTypeError>("The keys must be Array<string>."));

    napi_valuetype type = napi_undefined;
    // when there are 3 parameters, function needs to be parsed.
    if (argc == 3) {
        NAPI_CALL(env, napi_typeof(env, argv[funcIndex], &type));
        PRE_NAPI_ASSERT(env, type == napi_function || type == napi_undefined || type == napi_null,
            std::make_shared<ParamTypeError>("The callback must be function."));
    }
    auto [obj, instance] = GetSelfInstance(env, self);
    PRE_NAPI_ASSERT(env, obj != nullptr && instance.lock() != nullptr,
        std::make_shared<InnerError>("Failed to unwrap when unregister callback"));
    if (type == napi_function) {
        errCode = obj->UnRegisteredDataObserver(keys, argv[funcIndex]);
    } else {
        LOG_INFO("SubEvent op=off_all kit=ArkData event=dataChange");
        errCode = obj->UnRegisteredAllObservers(RegisterMode::DATA_CHANGE, keys);
    }
    PRE_NAPI_ASSERT(env, errCode == OK, std::make_shared<InnerError>(errCode));
    return nullptr;
}

int PreferencesProxy::UnRegisteredDataObserver(const std::vector<std::string> &keys, napi_value callback)
{
    std::lock_guard<std::mutex> lck(listMutex_);
    auto &observers = dataObservers_;
    bool isUnRegisterAll = (callback == nullptr);
    auto instance = GetInstance();
    if (instance == nullptr) {
        LOG_ERROR("The dataChange observer unsubscribed failed.");
        return E_INNER_ERROR;
    }
    auto it = observers.begin();
    while (it != observers.end()) {
        if (isUnRegisterAll || JSUtils::Equals(env_, callback, (*it)->GetCallback())) {
            int errCode = instance->UnRegisterDataObserver(*it, keys);
            if (errCode != E_OK && errCode != E_OBSERVER_RESERVE) {
                return errCode;
            } else if (errCode == E_OK) {
                (*it)->ClearCallback();
                it = observers.erase(it);
            } else {
                ++it;
            }
            if (!isUnRegisterAll) {
                break;
            }
        } else {
            ++it;
        }
    }
    LOG_DEBUG("The dataChange observer unsubscribed success.");
    return E_OK;
}
} // namespace PreferencesJsKit
} // namespace OHOS
/*
 * Copyright (c) 2024 Huawei Device Co., Ltd.
 * Licensed under the Apache License, Version 2.0 (the "License");
 * you may not use this file except in compliance with the License.
 * You may obtain a copy of the License at
 *
 * http://www.apache.org/licenses/LICENSE-2.0
 *
 * Unless required by applicable law or agreed to in writing, software
 * distributed under the License is distributed on an "AS IS" BASIS,
 * WITHOUT WARRANTIES OR CONDITIONS OF ANY KIND, either express or implied.
 * See the License for the specific language governing permissions and
 * limitations under the License.
 */

#include "preferences_value_parcel.h"

#include "log_print.h"
#include "preferences_errno.h"
#include "securec.h"

namespace OHOS {
namespace NativePreferences {

uint8_t PreferencesValueParcel::GetTypeIndex(const PreferencesValue &value)
{
    if (value.IsInt()) {
        return INT_TYPE;
    } else if (value.IsLong()) {
        return LONG_TYPE;
    } else if (value.IsFloat()) {
        return FLOAT_TYPE;
    } else if (value.IsDouble()) {
        return DOUBLE_TYPE;
    } else if (value.IsBool()) {
        return BOOL_TYPE;
    } else if (value.IsString()) {
        return STRING_TYPE;
    } else if (value.IsStringArray()) {
        return STRING_ARRAY_TYPE;
    } else if (value.IsBoolArray()) {
        return BOOL_ARRAY_TYPE;
    } else if (value.IsDoubleArray()) {
        return DOUBLE_ARRAY_TYPE;
    } else if (value.IsUint8Array()) {
        return UINT8_ARRAY_TYPE;
    } else if (value.IsObject()) {
        return OBJECT_TYPE;
    } else if (value.IsBigInt()) {
        return BIG_INT_TYPE;
    } else {
        return MONO_TYPE;
    }
}

uint32_t PreferencesValueParcel::CalSize(PreferencesValue value)
{
    uint8_t type = GetTypeIndex(value);
    switch (type) {
        case INT_TYPE:
            return sizeof(uint8_t) + sizeof(int);
        case LONG_TYPE:
            return sizeof(uint8_t) + sizeof(int64_t);
        case FLOAT_TYPE:
            return sizeof(uint8_t) + sizeof(float);
        case DOUBLE_TYPE:
            return sizeof(uint8_t) + sizeof(double);
        case BOOL_TYPE:
            return sizeof(uint8_t) + sizeof(bool);
        case OBJECT_TYPE:
        case STRING_TYPE: {
            uint32_t strLen = sizeof(uint8_t) + sizeof(size_t);
            strLen += (type == STRING_TYPE) ? std::get<std::string>(value.value_).size() :
                std::get<Object>(value.value_).valueStr.size();
            return  strLen;
        }
        case BOOL_ARRAY_TYPE:
            return sizeof(uint8_t) + sizeof(size_t) + std::get<std::vector<bool>>(value.value_).size() * sizeof(bool);
        case DOUBLE_ARRAY_TYPE:
            return sizeof(uint8_t) + sizeof(size_t) +
                std::get<std::vector<double>>(value.value_).size() * sizeof(double);
        case UINT8_ARRAY_TYPE:
            return sizeof(uint8_t) + sizeof(size_t) +
                ((std::get<std::vector<uint8_t>>(value.value_).size()) * sizeof(uint8_t));
        case STRING_ARRAY_TYPE: {
            uint32_t strArrBlobLen = sizeof(uint8_t) + sizeof(size_t);
            std::vector<std::string> strVec = std::get<std::vector<std::string>>(value.value_);

            for (size_t i = 0; i < strVec.size(); i++) {
                strArrBlobLen += sizeof(size_t);
                strArrBlobLen += strVec[i].size();
            }
            return strArrBlobLen;
        }
        case BIG_INT_TYPE:
            return sizeof(uint8_t) + sizeof(size_t) + sizeof(int64_t) +
                std::get<BigInt>(value.value_).words_.size() * sizeof(uint64_t);
        default:
            break;
    }
    return 0;
}

int PreferencesValueParcel::MarshallingBasicValueInner(const PreferencesValue &value, const uint8_t type,
    std::vector<uint8_t> &data)
{
    uint8_t *startAddr = data.data();
    size_t basicDataLen = 0;
    if (data.size() <= sizeof(uint8_t)) {
        LOG_ERROR("memcpy error when marshalling basic value, type: %{public}d", type);
        return E_ERROR;
    }
    size_t memLen = data.size() - sizeof(uint8_t);
    int errCode = E_OK;
    switch (type) {
        case INT_TYPE: {
            int intValue = std::get<int>(value.value_);
            basicDataLen = sizeof(int);
            errCode = memcpy_s(startAddr + sizeof(uint8_t), memLen, &intValue, basicDataLen);
            break;
        }
        case LONG_TYPE: {
            int64_t longValue = std::get<int64_t>(value.value_);
            basicDataLen = sizeof(int64_t);
            errCode = memcpy_s(startAddr + sizeof(uint8_t), memLen, &longValue, basicDataLen);
            break;
        }
        case FLOAT_TYPE: {
            float floatValue = std::get<float>(value.value_);
            basicDataLen = sizeof(float);
            errCode = memcpy_s(startAddr + sizeof(uint8_t), memLen, &floatValue, basicDataLen);
            break;
        }
        case DOUBLE_TYPE: {
            double doubleValue = std::get<double>(value.value_);
            basicDataLen = sizeof(double);
            errCode = memcpy_s(startAddr + sizeof(uint8_t), memLen, &doubleValue, basicDataLen);
            break;
        }
        case BOOL_TYPE: {
            bool boolValue = std::get<bool>(value.value_);
            basicDataLen = sizeof(bool);
            errCode = memcpy_s(startAddr + sizeof(uint8_t), memLen, &boolValue, basicDataLen);
            break;
        }
        default:
            break;
    }
    
    if (errCode != E_OK) {
        LOG_ERROR("memcpy failed when marshalling basic value, %{public}d", errCode);
        return E_ERROR;
    }
    return E_OK;
}

/**
 *     ------------------------
 *     |  type  |   BasicData   |
 *     ------------------------
 * len:  uint8_t   sizeof(int) or size of(Bool) e.g.
*/
int PreferencesValueParcel::MarshallingBasicValue(const PreferencesValue &value, const uint8_t type,
    std::vector<uint8_t> &data)
{
    uint8_t *startAddr = data.data();
    int errCode = memcpy_s(startAddr, data.size(), &type, sizeof(uint8_t));
    if (errCode != E_OK) {
        LOG_ERROR("memcpy failed when marshalling basic value's type, %{public}d", errCode);
        return E_NOT_SUPPORTED;
    }
    return MarshallingBasicValueInner(value, type, data);
}

/**
 *     -------------------------------------
 *     |  type  |   strLen   |   strData   |
 *     -------------------------------------
 * len:  uint8_t   size_t        strLen
*/
int PreferencesValueParcel::MarshallingStringValue(const PreferencesValue &value, const uint8_t type,
    std::vector<uint8_t> &data)
{
    std::string stringValue;
    if (type == OBJECT_TYPE) {
        Object objValue = std::get<Object>(value.value_);
        stringValue = objValue.valueStr;
    } else {
        // it's string type
        stringValue = std::get<std::string>(value.value_);
    }
    uint8_t *startAddr = data.data();
    int errCode = memcpy_s(startAddr, sizeof(uint8_t), &type, sizeof(uint8_t));
    if (errCode != E_OK) {
        LOG_ERROR("memcpy failed when marshalling string value's type, %{public}d", errCode);
        return -E_ERROR;
    }
    size_t strLen = stringValue.size();
    errCode = memcpy_s(startAddr + sizeof(uint8_t), sizeof(size_t), &strLen, sizeof(size_t));
    if (errCode != E_OK) {
        LOG_ERROR("memcpy failed when marshalling string value's str len, %{public}d", errCode);
        return -E_ERROR;
    }
    if (strLen == 0) {
        return E_OK;
    }
    errCode = memcpy_s(startAddr + sizeof(uint8_t) + sizeof(size_t), strLen,
        stringValue.c_str(), strLen);
    if (errCode != E_OK) {
        LOG_ERROR("memcpy failed when marshalling string value's str data, %{public}d", errCode);
        return -E_ERROR;
    }
    return E_OK;
}

/**
 *     --------------------------------------------------------------------
 *     |  type  |   vec_num   |  len1  |  str1  |  len2  |  str2  |  ...  |
 *     --------------------------------------------------------------------
 * len:  uint8_t   size_t        sizet     len1    size_t   len2
*/
int PreferencesValueParcel::MarshallingStringArrayValue(const PreferencesValue &value, const uint8_t type,
    std::vector<uint8_t> &data)
{
    std::vector<std::string> strVec = std::get<std::vector<std::string>>(value.value_);
    uint8_t *startAddr = data.data();
    // write type into data
    int errCode = memcpy_s(startAddr, sizeof(uint8_t), &type, sizeof(uint8_t));
    if (errCode != E_OK) {
        LOG_ERROR("memcpy failed when marshalling string array value's type, %{public}d", errCode);
        return -E_ERROR;
    }
    startAddr += sizeof(uint8_t);

    // write vector size into data
    size_t vecNum = strVec.size();
    errCode = memcpy_s(startAddr, sizeof(size_t), &vecNum, sizeof(size_t));
    if (errCode != E_OK) {
        LOG_ERROR("memcpy failed when marshalling string array value's vector num, %{public}d", errCode);
        return -E_ERROR;
    }
    startAddr += sizeof(size_t);

    // write every single str into data
    for (size_t i = 0; i < vecNum; i++) {
        size_t strLen = strVec[i].size();
        errCode = memcpy_s(startAddr, sizeof(size_t), &strLen, sizeof(size_t));
        if (errCode != E_OK) {
            LOG_ERROR("memcpy failed when marshalling string array value's str len, %{public}d", errCode);
            return -E_ERROR;
        }
        startAddr += sizeof(size_t);
        if (strLen == 0) {
            continue;
        }
        errCode = memcpy_s(startAddr, strLen, strVec[i].c_str(), strLen);
        if (errCode != E_OK) {
            LOG_ERROR("memcpy failed when marshalling string array value's str data, %{public}d", errCode);
            return -E_ERROR;
        }
        startAddr += strLen;
    }
    return E_OK;
}

int PreferencesValueParcel::MarshallingVecUInt8AfterType(const PreferencesValue &value, uint8_t *startAddr)
{
    std::vector<uint8_t> vec = std::get<std::vector<uint8_t>>(value.value_);
    size_t vecNum = vec.size();
    // write vec num
    int errCode = memcpy_s(startAddr, sizeof(size_t), &vecNum, sizeof(size_t));
    if (errCode != E_OK) {
        LOG_ERROR("memcpy failed when marshalling uint8 array value's vector num, %{public}d", errCode);
        return E_ERROR;
    }
    if (vecNum == 0) {
        return E_OK;
    }
    startAddr += sizeof(size_t);
    errCode = memcpy_s(startAddr, vecNum * sizeof(uint8_t), vec.data(), vecNum * sizeof(uint8_t));
    if (errCode != E_OK) {
        LOG_ERROR("memcpy failed when marshalling uint8 array value's data, %{public}d", errCode);
        return E_ERROR;
    }
    return errCode;
}

/**
 *     --------------------------------------------------------------------------
 *     |  type  |  vec_num  |    sign    |     data1     |     data2     | .... |
 *     --------------------------------------------------------------------------
 * len:  uint8_t   size_t   sizeof(int64_t)  sizeof(int64_t)    sizeof(int64_t)
*/
int PreferencesValueParcel::MarshallingVecBigIntAfterType(const PreferencesValue &value, uint8_t *startAddr)
{
    BigInt bigIntValue = std::get<BigInt>(value.value_);
    int64_t sign = static_cast<int64_t>(bigIntValue.sign_);
    std::vector<uint64_t> words = bigIntValue.words_;

    // write vec num
    size_t vecNum = words.size();
    int errCode = memcpy_s(startAddr, sizeof(size_t), &vecNum, sizeof(size_t));
    if (errCode != E_OK) {
        LOG_ERROR("memcpy failed when marshalling bigInt array value's vector num, %{public}d", errCode);
        return E_ERROR;
    }
    startAddr += sizeof(size_t);

    // write sign
    errCode = memcpy_s(startAddr, sizeof(int64_t), &sign, sizeof(int64_t));
    if (errCode != E_OK) {
        LOG_ERROR("memcpy failed when marshalling bigInt array value's sign, %{public}d", errCode);
        return E_ERROR;
    }
    startAddr += sizeof(int64_t);

    // write vec element
    for (size_t i = 0; i < vecNum; i++) {
        uint64_t item = words[i];
        errCode = memcpy_s(startAddr, sizeof(uint64_t), &item, sizeof(uint64_t));
        if (errCode != E_OK) {
            LOG_ERROR("memcpy failed when marshalling bigInt array value's words, %{public}d", errCode);
            return E_ERROR;
        }
        startAddr += sizeof(uint64_t);
    }
    return errCode;
}

int PreferencesValueParcel::MarshallingVecDoubleAfterType(const PreferencesValue &value, uint8_t *startAddr)
{
    std::vector<double> vec = std::get<std::vector<double>>(value.value_);
    size_t vecNum = vec.size();
    // write vec num
    int errCode = memcpy_s(startAddr, sizeof(size_t), &vecNum, sizeof(size_t));
    if (errCode != E_OK) {
        LOG_ERROR("memcpy failed when marshalling double array value's vector num, %{public}d", errCode);
        return E_ERROR;
    }
    startAddr += sizeof(size_t);

    // write vec element
    for (size_t i = 0; i < vecNum; i++) {
        double item = vec[i];
        errCode = memcpy_s(startAddr, sizeof(double), &item, sizeof(double));
        if (errCode != E_OK) {
            LOG_ERROR("memcpy failed when marshalling double array value's vector data, %{public}d", errCode);
            return E_ERROR;
        }
        startAddr += sizeof(double);
    }
    return errCode;
}

int PreferencesValueParcel::MarshallingVecBoolAfterType(const PreferencesValue &value, uint8_t *startAddr)
{
    const std::vector<bool> vec = std::get<std::vector<bool>>(value.value_);
    size_t vecNum = vec.size();
    // write vec num
    int errCode = memcpy_s(startAddr, sizeof(size_t), &vecNum, sizeof(size_t));
    if (errCode != E_OK) {
        LOG_ERROR("memcpy failed when marshalling bool array value's vector num, %{public}d", errCode);
        return E_ERROR;
    }
    startAddr += sizeof(size_t);

    // write vec element
    for (size_t i = 0; i < vecNum; i++) {
        bool item = vec[i];
        errCode = memcpy_s(startAddr, sizeof(bool), &item, sizeof(bool));
        if (errCode != E_OK) {
            LOG_ERROR("memcpy failed when marshalling bool array value's vector data, %{public}d", errCode);
            return E_ERROR;
        }
        startAddr += sizeof(bool);
    }
    return errCode;
}

/**
 *     -----------------------------------------------------------------------
 *     |  type  |  vec_num  |    data1    |    data2    |    data3    | .... |
 *     ----------------------------------------------------------------------
 * len:  uint8_t   size_t     sizeof(typ)    sizeof(typ)
*/
int PreferencesValueParcel::MarshallingBasicArrayValue(const PreferencesValue &value, const uint8_t type,
    std::vector<uint8_t> &data)
{
    uint8_t *startAddr = data.data();
    int errCode = memcpy_s(startAddr, sizeof(uint8_t), &type, sizeof(uint8_t));
    if (errCode != E_OK) {
        LOG_ERROR("memcpy failed when marshalling basic array value's type, %{public}d", errCode);
        return E_ERROR;
    }
    // write type
    startAddr += sizeof(uint8_t);

    switch (type) {
        case UINT8_ARRAY_TYPE:
            errCode = MarshallingVecUInt8AfterType(value, startAddr);
            break;
        case BIG_INT_TYPE:
            errCode = MarshallingVecBigIntAfterType(value, startAddr);
            break;
        case DOUBLE_ARRAY_TYPE:
            errCode = MarshallingVecDoubleAfterType(value, startAddr);
            break;
        case BOOL_ARRAY_TYPE:
            errCode = MarshallingVecBoolAfterType(value, startAddr);
            break;
        default:
            errCode = E_INVALID_ARGS;
            break;
    }
    return errCode;
}

int PreferencesValueParcel::MarshallingPreferenceValue(const PreferencesValue &value, std::vector<uint8_t> &data)
{
    int errCode = E_OK;
    uint8_t type = GetTypeIndex(value);
    switch (type) {
        case INT_TYPE:
        case LONG_TYPE:
        case FLOAT_TYPE:
        case DOUBLE_TYPE:
        case BOOL_TYPE:
            errCode = MarshallingBasicValue(value, type, data);
            break;
        case STRING_TYPE:
        case OBJECT_TYPE:
            errCode = MarshallingStringValue(value, type, data);
            break;
        case STRING_ARRAY_TYPE:
            errCode = MarshallingStringArrayValue(value, type, data);
            break;
        case UINT8_ARRAY_TYPE:
        case BIG_INT_TYPE:
        case DOUBLE_ARRAY_TYPE:
        case BOOL_ARRAY_TYPE:
            errCode = MarshallingBasicArrayValue(value, type, data);
            break;
        default:
            errCode = E_INVALID_ARGS;
            LOG_ERROR("MarshallingPreferenceValue failed, type invalid, %{public}d", errCode);
            break;
    }
    return errCode;
}

std::pair<int, PreferencesValue> PreferencesValueParcel::UnmarshallingBasicValue(const uint8_t type,
    const std::vector<uint8_t> &data)
{
    const uint8_t *startAddr = data.data();
    switch (type) {
        case INT_TYPE: {
            const int intValue = *(reinterpret_cast<const int *>(startAddr + sizeof(uint8_t)));
            return std::make_pair(E_OK, PreferencesValue(intValue));
        }
        case LONG_TYPE: {
            const int64_t longValue = *(reinterpret_cast<const int64_t *>(startAddr + sizeof(uint8_t)));
            return std::make_pair(E_OK, PreferencesValue(longValue));
        }
        case FLOAT_TYPE: {
            const float floatValue = *(reinterpret_cast<const float *>(startAddr + sizeof(uint8_t)));
            return std::make_pair(E_OK, PreferencesValue(floatValue));
        }
        case DOUBLE_TYPE: {
            const double doubleValue = *(reinterpret_cast<const double *>(startAddr + sizeof(uint8_t)));
            return std::make_pair(E_OK, PreferencesValue(doubleValue));
        }
        case BOOL_TYPE: {
            const bool boolValue = *(reinterpret_cast<const bool *>(startAddr + sizeof(uint8_t)));
            return std::make_pair(E_OK, PreferencesValue(boolValue));
        }
        default:
            break;
    }
    return std::make_pair(E_INVALID_ARGS, PreferencesValue(0));
}

std::pair<int, PreferencesValue> PreferencesValueParcel::UnmarshallingStringValue(const uint8_t type,
    const std::vector<uint8_t> &data)
{
    const uint8_t *startAddr = data.data();
    std::string strValue;
    size_t strLen = *(reinterpret_cast<const size_t *>(startAddr + sizeof(uint8_t)));
    if (strLen == 0) {
        strValue = "";
    } else {
        strValue.resize(strLen);
        strValue.assign(startAddr + sizeof(uint8_t) + sizeof(size_t), startAddr + sizeof(uint8_t) + sizeof(size_t) +
            strLen);
    }

    if (type == OBJECT_TYPE) {
        Object obj;
        obj.valueStr = strValue;
        return std::make_pair(E_OK, PreferencesValue(obj));
    } else if (type == STRING_TYPE) {
        return std::make_pair(E_OK, PreferencesValue(strValue));
    }
    return std::make_pair(E_INVALID_ARGS, PreferencesValue(0));
}

std::pair<int, PreferencesValue> PreferencesValueParcel::UnmarshallingStringArrayValue(const uint8_t type,
    const std::vector<uint8_t> &data)
{
    if (type != STRING_ARRAY_TYPE) {
        return std::make_pair(E_INVALID_ARGS, PreferencesValue(0));
    }

    const uint8_t *startAddr = data.data() + sizeof(uint8_t);
    size_t vecNum = *(reinterpret_cast<const size_t *>(startAddr));
    startAddr += sizeof(size_t);

    std::vector<std::string> strVec;
    strVec.resize(vecNum);
    for (size_t i = 0; i < vecNum; i++) {
        size_t strLen = *(reinterpret_cast<const size_t *>(startAddr));
        startAddr += sizeof(size_t);
        std::string strValue;
        if (strLen == 0) {
            strValue = "";
        } else {
            strValue.resize(strLen);
            strValue.assign(startAddr, startAddr + strLen);
        }
        strVec[i] = strValue;
        startAddr += strLen;
    }
    return std::make_pair(E_OK, PreferencesValue(strVec));
}

std::pair<int, PreferencesValue> PreferencesValueParcel::UnmarshallingVecUInt8(const std::vector<uint8_t> &data)
{
    const uint8_t *startAddr = data.data() + sizeof(uint8_t);
    size_t vecNum = *(reinterpret_cast<const size_t *>(startAddr));
    startAddr += sizeof(size_t);

    std::vector<uint8_t> vec;
    vec.resize(vecNum);
    for (size_t i = 0; i < vecNum; i++) {
        uint8_t element = *(reinterpret_cast<const uint8_t *>(startAddr));
        vec[i] = element;
        startAddr += sizeof(uint8_t);
    }
    return std::make_pair(E_OK, PreferencesValue(vec));
}

std::pair<int, PreferencesValue> PreferencesValueParcel::UnmarshallingVecDouble(const std::vector<uint8_t> &data)
{
    const uint8_t *startAddr = data.data() + sizeof(uint8_t);
    size_t vecNum = *(reinterpret_cast<const size_t *>(startAddr));
    startAddr += sizeof(size_t);

    std::vector<double> vec;
    vec.resize(vecNum);
    for (size_t i = 0; i < vecNum; i++) {
        double element = *(reinterpret_cast<const double *>(startAddr));
        vec[i] = element;
        startAddr += sizeof(double);
    }
    return std::make_pair(E_OK, PreferencesValue(vec));
}

std::pair<int, PreferencesValue> PreferencesValueParcel::UnmarshallingVecBool(const std::vector<uint8_t> &data)
{
    const uint8_t *startAddr = data.data() + sizeof(uint8_t);
    size_t vecNum = *(reinterpret_cast<const size_t *>(startAddr));
    startAddr += sizeof(size_t);

    std::vector<bool> vec;
    vec.resize(vecNum);
    for (size_t i = 0; i < vecNum; i++) {
        bool element = *(reinterpret_cast<const bool *>(startAddr));
        vec[i] = element;
        startAddr += sizeof(bool);
    }
    return std::make_pair(E_OK, PreferencesValue(vec));
}

std::pair<int, PreferencesValue> PreferencesValueParcel::UnmarshallingVecBigInt(const std::vector<uint8_t> &data)
{
    const uint8_t *startAddr = data.data() + sizeof(uint8_t);
    size_t vecNum = *(reinterpret_cast<const size_t *>(startAddr));
    startAddr += sizeof(size_t);

    int64_t sign = *(reinterpret_cast<const int64_t *>(startAddr));
    startAddr += sizeof(int64_t);

    std::vector<uint64_t> vec;
    vec.resize(vecNum);
    for (size_t i = 0; i < vecNum; i++) {
        uint64_t element = *(reinterpret_cast<const uint64_t *>(startAddr));
        vec[i] = element;
        startAddr += sizeof(uint64_t);
    }
    BigInt bigIntValue = BigInt(vec, sign);
    return std::make_pair(E_OK, PreferencesValue(bigIntValue));
}

std::pair<int, PreferencesValue> PreferencesValueParcel::UnmarshallingBasicArrayValue(const uint8_t type,
    const std::vector<uint8_t> &data)
{
    switch (type) {
        case UINT8_ARRAY_TYPE:
            return UnmarshallingVecUInt8(data);
            break;
        case BIG_INT_TYPE:
            return UnmarshallingVecBigInt(data);
            break;
        case DOUBLE_ARRAY_TYPE:
            return UnmarshallingVecDouble(data);
            break;
        case BOOL_ARRAY_TYPE:
            return UnmarshallingVecBool(data);
            break;
        default:
            break;
    }
    return std::make_pair(E_INVALID_ARGS, PreferencesValue(0));
}

std::pair<int, PreferencesValue> PreferencesValueParcel::UnmarshallingPreferenceValue(const std::vector<uint8_t> &data)
{
    PreferencesValue value(0);
    if (data.empty()) {
        LOG_ERROR("UnmarshallingPreferenceValue failed, data empty, %{public}d", E_INVALID_ARGS);
        return std::make_pair(E_INVALID_ARGS, value);
    }
    uint8_t type = data[0];

    switch (type) {
        case INT_TYPE:
        case LONG_TYPE:
        case FLOAT_TYPE:
        case DOUBLE_TYPE:
        case BOOL_TYPE:
            return UnmarshallingBasicValue(type, data);
        case OBJECT_TYPE:
        case STRING_TYPE:
            return UnmarshallingStringValue(type, data);
        case STRING_ARRAY_TYPE:
            return UnmarshallingStringArrayValue(type, data);
        case UINT8_ARRAY_TYPE:
        case BIG_INT_TYPE:
        case DOUBLE_ARRAY_TYPE:
        case BOOL_ARRAY_TYPE:
            return UnmarshallingBasicArrayValue(type, data);
        default:
            break;
    }

    return std::make_pair(E_INVALID_ARGS, value);
}
} // namespace NativePreferences
} // namespace OHOS
/*
 * Copyright (c) 2021 Huawei Device Co., Ltd.
 * Licensed under the Apache License, Version 2.0 (the "License");
 * you may not use this file except in compliance with the License.
 * You may obtain a copy of the License at
 *
 * http://www.apache.org/licenses/LICENSE-2.0
 *
 * Unless required by applicable law or agreed to in writing, software
 * distributed under the License is distributed on an "AS IS" BASIS,
 * WITHOUT WARRANTIES OR CONDITIONS OF ANY KIND, either express or implied.
 * See the License for the specific language governing permissions and
 * limitations under the License.
 */

#include "napi_preferences.h"

#include <algorithm>
#include <cerrno>
#include <climits>
#include <cmath>
#include <list>

#include "js_sendable_utils.h"
#include "napi_async_call.h"
#include "preferences_error.h"
#include "preferences.h"
#include "preferences_errno.h"
#include "preferences_value.h"

using namespace OHOS::NativePreferences;
using namespace OHOS::PreferencesJsKit;
namespace OHOS::Sendable::JSPreferences {
#define MAX_KEY_LENGTH Preferences::MAX_KEY_LENGTH
#define MAX_VALUE_LENGTH Preferences::MAX_VALUE_LENGTH

struct PreferencesAsyncContext : public BaseContext {
    std::weak_ptr<Preferences> instance_;
    std::string key;
    PreferencesValue defValue = PreferencesValue(static_cast<int64_t>(0));
    napi_ref inputValueRef = nullptr;
    std::unordered_map<std::string, PreferencesValue> allElements;
    bool hasKey = false;
    std::vector<std::weak_ptr<PreferencesObserver>> preferencesObservers;

    PreferencesAsyncContext()
    {
    }
    virtual ~PreferencesAsyncContext(){};
};

static thread_local napi_ref constructor_ = nullptr;

PreferencesProxy::PreferencesProxy()
{
}

PreferencesProxy::~PreferencesProxy()
{
    std::lock_guard<decltype(mutex_)> lockGuard(mutex_);
    observers_.clear();
}

void PreferencesProxy::Destructor(napi_env env, void *nativeObject, void *finalize_hint)
{
    PreferencesProxy *obj = static_cast<PreferencesProxy *>(nativeObject);
    if (obj != nullptr) {
        delete obj;
    }
}

void PreferencesProxy::Init(napi_env env, napi_value exports)
{
    napi_property_descriptor descriptors[] = {
        DECLARE_NAPI_FUNCTION_WITH_DATA("put", SetValue, ASYNC),
        DECLARE_NAPI_FUNCTION_WITH_DATA("putSync", SetValue, SYNC),
        DECLARE_NAPI_FUNCTION_WITH_DATA("get", GetValue, ASYNC),
        DECLARE_NAPI_FUNCTION_WITH_DATA("getSync", GetValue, SYNC),
        DECLARE_NAPI_FUNCTION_WITH_DATA("getAll", GetAll, ASYNC),
        DECLARE_NAPI_FUNCTION_WITH_DATA("getAllSync", GetAll, SYNC),
        DECLARE_NAPI_FUNCTION_WITH_DATA("delete", Delete, ASYNC),
        DECLARE_NAPI_FUNCTION_WITH_DATA("deleteSync", Delete, SYNC),
        DECLARE_NAPI_FUNCTION_WITH_DATA("clear", Clear, ASYNC),
        DECLARE_NAPI_FUNCTION_WITH_DATA("clearSync", Clear, SYNC),
        DECLARE_NAPI_FUNCTION_WITH_DATA("has", HasKey, ASYNC),
        DECLARE_NAPI_FUNCTION_WITH_DATA("hasSync", HasKey, SYNC),
        DECLARE_NAPI_FUNCTION_WITH_DATA("flush", Flush, ASYNC),
        DECLARE_NAPI_FUNCTION_WITH_DATA("flushSync", Flush, SYNC),
        DECLARE_NAPI_FUNCTION("on", RegisterObserver),
        DECLARE_NAPI_FUNCTION("off", UnregisterObserver),
    };

    napi_value cons = nullptr;
    napi_define_sendable_class(env, "Preferences", NAPI_AUTO_LENGTH, New, nullptr,
        sizeof(descriptors) / sizeof(napi_property_descriptor), descriptors, nullptr, &cons);

    napi_create_reference(env, cons, 1, &constructor_);
}

napi_status PreferencesProxy::NewInstance(
    napi_env env, std::shared_ptr<OHOS::NativePreferences::Preferences> value, napi_value *instance)
{
    if (value == nullptr) {
        LOG_ERROR("PreferencesProxy::NewInstance get native preferences is null");
        return napi_invalid_arg;
    }
    napi_value cons;
    napi_status status = napi_get_reference_value(env, constructor_, &cons);
    if (status != napi_ok) {
        return status;
    }

    status = napi_new_instance(env, cons, 0, nullptr, instance);
    if (status != napi_ok) {
        return status;
    }

    PreferencesProxy *obj = new (std::nothrow) PreferencesProxy();
    if (obj == nullptr) {
        LOG_ERROR("PreferencesProxy::New new failed, obj is nullptr");
        return napi_invalid_arg;
    }
    obj->SetInstance(value);
    status = napi_wrap_sendable(env, *instance, obj, PreferencesProxy::Destructor, nullptr);
    if (status != napi_ok) {
        delete obj;
        return status;
    }

    return napi_ok;
}

napi_value PreferencesProxy::New(napi_env env, napi_callback_info info)
{
    napi_value thiz = nullptr;
    NAPI_CALL(env, napi_get_cb_info(env, info, nullptr, nullptr, &thiz, nullptr));
    if (thiz == nullptr) {
        LOG_WARN("get this failed");
        return nullptr;
    }
    return thiz;
}

int ParseKey(napi_env env, const napi_value arg, std::shared_ptr<PreferencesAsyncContext> context)
{
    int32_t rc = Utils::ConvertFromSendable(env, arg, context->key);
    PRE_CHECK_RETURN_ERR_SET(rc == napi_ok, std::make_shared<ParamTypeError>("The key must be string."));
    PRE_CHECK_RETURN_ERR_SET(context->key.length() <= MAX_KEY_LENGTH,
        std::make_shared<ParamTypeError>("The key must be less than 1024 bytes."));
    return OK;
}

int ParseDefValue(const napi_env env, const napi_value jsVal, std::shared_ptr<PreferencesAsyncContext> context)
{
    int32_t rc = Utils::ConvertFromSendable(env, jsVal, context->defValue.value_);
    if (rc == EXCEED_MAX_LENGTH) {
        PRE_CHECK_RETURN_ERR_SET(rc == napi_ok,
            std::make_shared<ParamTypeError>("The type of value must be less then 16 * 1024 * 1024 btyes."));
    }
    PRE_CHECK_RETURN_ERR_SET(rc == napi_ok, std::make_shared<ParamTypeError>("The type of value must be ValueType."));
    return OK;
}

std::pair<PreferencesProxy *, std::weak_ptr<Preferences>> PreferencesProxy::GetSelfInstance(
    napi_env env, napi_value self)
{
    void *boundObj = nullptr;
    napi_unwrap_sendable(env, self, &boundObj);
    if (boundObj != nullptr) {
        PreferencesProxy *obj = reinterpret_cast<PreferencesProxy *>(boundObj);
        return { obj, obj->GetInstance() };
    }
    return { nullptr, std::weak_ptr<Preferences>() };
}

int GetAllExecute(napi_env env, std::shared_ptr<PreferencesAsyncContext> context, napi_value &result)
{
    std::vector<napi_property_descriptor> descriptors;
    descriptors.reserve(context->allElements.size());
    for (const auto &[key, value] : context->allElements) {
        descriptors.push_back(napi_property_descriptor(
            DECLARE_NAPI_DEFAULT_PROPERTY(key.c_str(), Utils::ConvertToSendable(env, value.value_))));
    }
    napi_create_sendable_object_with_properties(env, descriptors.size(), descriptors.data(), &result);
    return OK;
}

napi_value PreferencesProxy::GetAll(napi_env env, napi_callback_info info)
{
    LOG_DEBUG("GetAll start");
    auto context = std::make_shared<PreferencesAsyncContext>();
    auto input = [context](napi_env env, size_t argc, napi_value *argv, napi_value self) {
        PRE_CHECK_RETURN_VOID_SET(argc == 0, std::make_shared<ParamNumError>("0 or 1"));
        std::tie(context->boundObj, context->instance_) = GetSelfInstance(env, self);
        PRE_CHECK_RETURN_VOID_SET(context->boundObj != nullptr, std::make_shared<InnerError>("Failed to unwrap when "
                                                                                             "getting all."));
    };
    auto exec = [context]() -> int {
        auto instance = context->instance_.lock();
        if (instance == nullptr) {
            return E_INNER_ERROR;
        }
        context->allElements = instance->GetAllDatas();
        return OK;
    };
    auto output = [context](napi_env env, napi_value &result) { GetAllExecute(env, context, result); };
    context->SetAction(env, info, input, exec, output);

    PRE_CHECK_RETURN_NULL(context->error == nullptr || context->error->GetCode() == OK);
    return AsyncCall::Call(env, context, "SendablePreferencesGetAll");
}

napi_value PreferencesProxy::GetValue(napi_env env, napi_callback_info info)
{
    LOG_DEBUG("GetValue start");
    auto context = std::make_shared<PreferencesAsyncContext>();
    auto input = [context](napi_env env, size_t argc, napi_value *argv, napi_value self) {
        PRE_CHECK_RETURN_VOID_SET(argc == 2, std::make_shared<ParamNumError>("2 or 3"));
        PRE_CHECK_RETURN_VOID(ParseKey(env, argv[0], context) == OK);
        napi_create_reference(env, argv[1], 1, &context->inputValueRef);
        std::tie(context->boundObj, context->instance_) = GetSelfInstance(env, self);
        PRE_CHECK_RETURN_VOID_SET(context->boundObj != nullptr, std::make_shared<InnerError>("Failed to unwrap when "
                                                                                             "getting value."));
    };
    auto exec = [context]() -> int {
        auto instance = context->instance_.lock();
        if (instance == nullptr) {
            return E_INNER_ERROR;
        }
        context->hasKey = instance->HasKey(context->key);
        context->defValue = instance->Get(context->key, context->defValue);
        return OK;
    };
    auto output = [context](napi_env env, napi_value &result) {
        if (!context->hasKey) {
            LOG_DEBUG("GetValue get default value.");
            napi_get_reference_value(env, context->inputValueRef, &result);
        } else {
            result = Utils::ConvertToSendable(env, context->defValue.value_);
        }
        napi_delete_reference(env, context->inputValueRef);
        PRE_CHECK_RETURN_VOID_SET(result != nullptr, std::make_shared<InnerError>("Failed to delete reference when "
                                                                                   "getting value."));
    };
    context->SetAction(env, info, input, exec, output);

    PRE_CHECK_RETURN_NULL(context->error == nullptr || context->error->GetCode() == OK);
    return AsyncCall::Call(env, context, "SendablePreferencesGetValue");
}

napi_value PreferencesProxy::SetValue(napi_env env, napi_callback_info info)
{
    LOG_DEBUG("SetValue start");
    auto context = std::make_shared<PreferencesAsyncContext>();
    auto input = [context](napi_env env, size_t argc, napi_value *argv, napi_value self) {
        PRE_CHECK_RETURN_VOID_SET(argc == 2, std::make_shared<ParamNumError>("2 or 3"));
        PRE_CHECK_RETURN_VOID(ParseKey(env, argv[0], context) == OK);
        PRE_CHECK_RETURN_VOID(ParseDefValue(env, argv[1], context) == OK);
        std::tie(context->boundObj, context->instance_) = GetSelfInstance(env, self);
        PRE_CHECK_RETURN_VOID_SET(context->boundObj != nullptr, std::make_shared<InnerError>("Failed to unwrap when "
                                                                                             "setting value."));
    };
    auto exec = [context]() -> int {
        auto instance = context->instance_.lock();
        if (instance == nullptr) {
            return E_INNER_ERROR;
        }
        return instance->Put(context->key, context->defValue);
    };
    auto output = [context](napi_env env, napi_value &result) {
        napi_status status = napi_get_undefined(env, &result);
        PRE_CHECK_RETURN_VOID_SET(status == napi_ok, std::make_shared<InnerError>("Failed to get undefined when "
                                                                                   "setting value."));
        LOG_DEBUG("SetValue end.");
    };
    context->SetAction(env, info, input, exec, output);

    PRE_CHECK_RETURN_NULL(context->error == nullptr || context->error->GetCode() == OK);
    return AsyncCall::Call(env, context, "SendablePreferencesSetValue");
}

napi_value PreferencesProxy::Delete(napi_env env, napi_callback_info info)
{
    LOG_DEBUG("Delete start");
    auto context = std::make_shared<PreferencesAsyncContext>();
    auto input = [context](napi_env env, size_t argc, napi_value *argv, napi_value self) {
        PRE_CHECK_RETURN_VOID_SET(argc == 1, std::make_shared<ParamNumError>("1 or 2"));
        PRE_CHECK_RETURN_VOID(ParseKey(env, argv[0], context) == OK);
        std::tie(context->boundObj, context->instance_) = GetSelfInstance(env, self);
        PRE_CHECK_RETURN_VOID_SET(context->boundObj != nullptr, std::make_shared<InnerError>("Failed to unwrap when "
                                                                                             "deleting value."));
    };
    auto exec = [context]() -> int {
        auto instance = context->instance_.lock();
        if (instance == nullptr) {
            return E_INNER_ERROR;
        }
        return instance->Delete(context->key);
    };
    auto output = [context](napi_env env, napi_value &result) {
        napi_status status = napi_get_undefined(env, &result);
        PRE_CHECK_RETURN_VOID_SET(status == napi_ok, std::make_shared<InnerError>("Failed to get undefined when "
                                                                                   "deleting value."));
        LOG_DEBUG("Delete end.");
    };
    context->SetAction(env, info, input, exec, output);

    PRE_CHECK_RETURN_NULL(context->error == nullptr || context->error->GetCode() == OK);
    return AsyncCall::Call(env, context, "SendablePreferencesDelete");
}

napi_value PreferencesProxy::HasKey(napi_env env, napi_callback_info info)
{
    LOG_DEBUG("HasKey start");
    auto context = std::make_shared<PreferencesAsyncContext>();
    auto input = [context](napi_env env, size_t argc, napi_value *argv, napi_value self) {
        PRE_CHECK_RETURN_VOID_SET(argc == 1, std::make_shared<ParamNumError>("1 or 2"));
        PRE_CHECK_RETURN_VOID(ParseKey(env, argv[0], context) == OK);
        std::tie(context->boundObj, context->instance_) = GetSelfInstance(env, self);
        PRE_CHECK_RETURN_VOID_SET(context->boundObj != nullptr, std::make_shared<InnerError>("Failed to unwrap when "
                                                                                             "having key."));
    };
    auto exec = [context]() -> int {
        auto instance = context->instance_.lock();
        if (instance == nullptr) {
            return E_INNER_ERROR;
        }
        context->hasKey = instance->HasKey(context->key);
        return OK;
    };
    auto output = [context](napi_env env, napi_value &result) {
        napi_status status = napi_get_boolean(env, context->hasKey, &result);
        PRE_CHECK_RETURN_VOID_SET(status == napi_ok, std::make_shared<InnerError>("Failed to get boolean when having "
                                                                                   "key."));
        LOG_DEBUG("HasKey end.");
    };
    context->SetAction(env, info, input, exec, output);

    PRE_CHECK_RETURN_NULL(context->error == nullptr || context->error->GetCode() == OK);
    return AsyncCall::Call(env, context, "SendablePreferencesHasKey");
}

napi_value PreferencesProxy::Flush(napi_env env, napi_callback_info info)
{
    LOG_DEBUG("Flush start");
    auto context = std::make_shared<PreferencesAsyncContext>();
    auto input = [context](napi_env env, size_t argc, napi_value *argv, napi_value self) {
        PRE_CHECK_RETURN_VOID_SET(argc == 0, std::make_shared<ParamNumError>("0 or 1"));
        std::tie(context->boundObj, context->instance_) = GetSelfInstance(env, self);
        PRE_CHECK_RETURN_VOID_SET(context->boundObj != nullptr, std::make_shared<InnerError>("Failed to unwrap when "
                                                                                             "flushing."));
    };
    auto exec = [context]() -> int {
        auto instance = context->instance_.lock();
        if (instance == nullptr) {
            return E_INNER_ERROR;
        }
        return instance->FlushSync();
    };
    auto output = [context](napi_env env, napi_value &result) {
        napi_status status = napi_get_undefined(env, &result);
        PRE_CHECK_RETURN_VOID_SET(status == napi_ok, std::make_shared<InnerError>("Failed to get undefined when "
                                                                                   "flushing."));
        LOG_DEBUG("Flush end.");
    };
    context->SetAction(env, info, input, exec, output);

    PRE_CHECK_RETURN_NULL(context->error == nullptr || context->error->GetCode() == OK);
    return AsyncCall::Call(env, context, "SendablePreferencesFlush");
}

napi_value PreferencesProxy::Clear(napi_env env, napi_callback_info info)
{
    LOG_DEBUG("Clear start");
    auto context = std::make_shared<PreferencesAsyncContext>();
    auto input = [context](napi_env env, size_t argc, napi_value *argv, napi_value self) {
        PRE_CHECK_RETURN_VOID_SET(argc == 0, std::make_shared<ParamNumError>("0 or 1"));
        std::tie(context->boundObj, context->instance_) = GetSelfInstance(env, self);
        PRE_CHECK_RETURN_VOID_SET(context->boundObj != nullptr, std::make_shared<InnerError>("Failed to unwrap unwrap "
                                                                                             "when clearing."));
    };
    auto exec = [context]() -> int {
        auto instance = context->instance_.lock();
        if (instance == nullptr) {
            return E_INNER_ERROR;
        }
        return instance->Clear();
    };
    auto output = [context](napi_env env, napi_value &result) {
        napi_status status = napi_get_undefined(env, &result);
        PRE_CHECK_RETURN_VOID_SET(status == napi_ok, std::make_shared<InnerError>("Failed to get undefined when "
                                                                                   "clearing."));
        LOG_DEBUG("Clear end.");
    };
    context->SetAction(env, info, input, exec, output);

    PRE_CHECK_RETURN_NULL(context->error == nullptr || context->error->GetCode() == OK);
    return AsyncCall::Call(env, context, "SendablePreferencesClear");
}

napi_value PreferencesProxy::RegisterObserver(napi_env env, napi_callback_info info)
{
    napi_value thiz = nullptr;
    size_t argc = 3;            // 3 is specifies the length of the provided argc array
    napi_value args[3] = { 0 }; // 3 is the max args length

    NAPI_CALL(env, napi_get_cb_info(env, info, &argc, args, &thiz, nullptr));
    // This interface must have 2 or 3 parameters.
    PRE_NAPI_ASSERT(env, argc == 2 || argc == 3, std::make_shared<ParamNumError>("2 or 3"));
    napi_valuetype type;
    NAPI_CALL(env, napi_typeof(env, args[0], &type));
    PRE_NAPI_ASSERT(env, type == napi_string, std::make_shared<ParamTypeError>("The registerMode must be string."));
    std::string registerMode;
    Utils::ConvertFromSendable(env, args[0], registerMode);
    PRE_NAPI_ASSERT(env,
        registerMode == STR_CHANGE || registerMode == STR_MULTI_PRECESS_CHANGE || registerMode == STR_DATA_CHANGE,
        std::make_shared<ParamTypeError>("The registerMode must be 'change' or 'multiProcessChange' or "
                                         "'dataChange'."));

    size_t funIndex = 1;
    std::vector<std::string> keys;
    auto mode = ConvertToRegisterMode(registerMode);
    if (mode == Observer::DATA_CHANGE) {
        int errCode = Utils::ConvertFromSendable(env, args[funIndex], keys);
        PRE_NAPI_ASSERT(env, errCode == napi_ok && !keys.empty(),
            std::make_shared<ParamTypeError>("The keys must be Array<string>."));
        funIndex++;
    }

    PRE_NAPI_ASSERT(env, argc == funIndex + 1, std::make_shared<ParamNumError>("2 or 3"));
    NAPI_CALL(env, napi_typeof(env, args[funIndex], &type));
    PRE_NAPI_ASSERT(env, type == napi_function, std::make_shared<ParamTypeError>("The callback must be function."));

    auto [obj, instance] = GetSelfInstance(env, thiz);
    PRE_NAPI_ASSERT(env, obj != nullptr && obj->GetInstance() != nullptr,
        std::make_shared<InnerError>("Failed to unwrap when register callback"));
    int errCode = obj->RegisteredObserver(env, args[funIndex], mode, keys);
    LOG_DEBUG("The observer subscribe %{public}d.", errCode);
    PRE_NAPI_ASSERT(env, errCode == OK, std::make_shared<InnerError>(errCode));
    return nullptr;
}

napi_value PreferencesProxy::UnregisterObserver(napi_env env, napi_callback_info info)
{
    napi_value thiz = nullptr;
    size_t argc = 3;            // 3 is specifies the length of the provided argc array
    napi_value args[3] = { 0 }; // 3 is the max args length

    NAPI_CALL(env, napi_get_cb_info(env, info, &argc, args, &thiz, nullptr));
    PRE_NAPI_ASSERT(env, argc > 0, std::make_shared<ParamNumError>("more than 1"));

    napi_valuetype type;
    NAPI_CALL(env, napi_typeof(env, args[0], &type));
    PRE_NAPI_ASSERT(env, type == napi_string, std::make_shared<ParamTypeError>("The registerMode must be string."));

    std::string registerMode;
    Utils::ConvertFromSendable(env, args[0], registerMode);
    PRE_NAPI_ASSERT(env,
        registerMode == STR_CHANGE || registerMode == STR_MULTI_PRECESS_CHANGE || registerMode == STR_DATA_CHANGE,
        std::make_shared<ParamTypeError>("The unRegisterMode must be 'change' or 'multiProcessChange' or "
                                         "'dataChange'."));

    size_t funIndex = 1;
    napi_value callback = nullptr;
    std::vector<std::string> keys;
    auto mode = ConvertToRegisterMode(registerMode);
    if (mode == Observer::DATA_CHANGE) {
        int errCode = Utils::ConvertFromSendable(env, args[funIndex], keys);
        PRE_NAPI_ASSERT(env, errCode == napi_ok && !keys.empty(),
            std::make_shared<ParamTypeError>("The keys must be Array<string>."));
        funIndex++;
    }

    PRE_NAPI_ASSERT(env, argc <= funIndex + 1, std::make_shared<ParamNumError>("1 or 2 or 3"));
    if (argc == funIndex + 1) {
        NAPI_CALL(env, napi_typeof(env, args[funIndex], &type));
        PRE_NAPI_ASSERT(env, type == napi_function || type == napi_undefined || type == napi_null,
            std::make_shared<ParamTypeError>("The callback must be function."));
        callback = args[funIndex];
    }

    auto [obj, instance] = GetSelfInstance(env, thiz);
    PRE_NAPI_ASSERT(env, obj != nullptr, std::make_shared<InnerError>("Failed to unwrap when unregister callback"));

    if (callback == nullptr) {
        std::string event = (mode == RegisterMode::DATA_CHANGE) ? "dataChange" : registerMode;
        LOG_INFO("SubEvent op=off_all kit=ArkData event=%{public}s", event.c_str());
    }

    int errCode = obj->UnregisteredObserver(env, callback, mode, keys);
    LOG_DEBUG("The observer unsubscribe 0x%{public}x.", errCode);
    PRE_NAPI_ASSERT(env, errCode == OK, std::make_shared<InnerError>(errCode));
    return nullptr;
}

RegisterMode PreferencesProxy::ConvertToRegisterMode(const std::string &mode)
{
    if (mode == STR_CHANGE) {
        return RegisterMode::LOCAL_CHANGE;
    } else if (mode == STR_MULTI_PRECESS_CHANGE) {
        return RegisterMode::MULTI_PRECESS_CHANGE;
    } else {
        return RegisterMode::DATA_CHANGE;
    }
}

int PreferencesProxy::RegisteredObserver(
    napi_env env, napi_value callback, RegisterMode mode, const std::vector<std::string> &keys)
{
    std::lock_guard<decltype(mutex_)> lockGuard(mutex_);
    auto it = observers_.find(env);
    if (it == observers_.end()) {
        it = observers_.emplace(
            std::piecewise_construct, std::forward_as_tuple(env), std::forward_as_tuple(env, this)).first;
    }
    if (it == observers_.end()) {
        return E_INNER_ERROR;
    }
    return it->second.Subscribe(callback, mode, keys);
}

int PreferencesProxy::UnregisteredObserver(
    napi_env env, napi_value callback, RegisterMode mode, const std::vector<std::string> &keys)
{
    std::lock_guard<decltype(mutex_)> lockGuard(mutex_);
    auto it = observers_.find(env);
    if (it == observers_.end()) {
        return E_OK;
    }
    return it->second.Unsubscribe(callback, mode, keys);
}

PreferencesProxy::JSObservers::~JSObservers()
{
    for (int mode = 0; mode < RegisterMode::CHANGE_BUTT; ++mode) {
        Unsubscribe(nullptr, RegisterMode(mode), {});
    }
    napi_remove_env_cleanup_hook(env_, &CleanEnv, this);
    uvQueue_ = nullptr;
    env_ = nullptr;
    proxy_ = nullptr;
}

PreferencesProxy::JSObservers::JSObservers(napi_env env, PreferencesProxy *proxy) : env_(env), proxy_(proxy)
{
    uvQueue_ = std::make_shared<UvQueue>(env);
    napi_add_env_cleanup_hook(env_, &CleanEnv, this);
}

void PreferencesProxy::JSObservers::CleanEnv(void *obj)
{
    auto *realObj = reinterpret_cast<JSObservers *>(obj);
    if (realObj == nullptr) {
        return;
    }
    auto proxy = realObj->proxy_;
    auto env = realObj->env_;
    if (proxy == nullptr || env == nullptr) {
        return;
    }

    std::lock_guard<decltype(proxy->mutex_)> lockGuard(proxy->mutex_);
    proxy->observers_.erase(env);
}

int PreferencesProxy::JSObservers::Subscribe(
    napi_value callback, RegisterMode mode, const std::vector<std::string> &keys)
{
    auto &observers = observers_[mode];
    auto observerIt = std::find_if(
        observers.begin(), observers.end(), [env = env_, callback](std::shared_ptr<JSObserverImpl> observer) {
            if (observer == nullptr) {
                return false;
            }
            return JSUtils::Equals(env, callback, observer->GetCallback());
        });
    if (observerIt != observers.end()) {
        return E_OK;
    }

    auto jsObserver = std::make_shared<JSObserverImpl>(uvQueue_, callback);
    auto instance = proxy_->GetInstance();
    if (instance == nullptr) {
        return E_INNER_ERROR;
    }
    auto errCode = instance->Subscribe(jsObserver, mode, keys);
    if (errCode != E_OK) {
        return errCode;
    }
    observers.push_back(jsObserver);
    return errCode;
}

int PreferencesProxy::JSObservers::Unsubscribe(
    napi_value callback, RegisterMode mode, const std::vector<std::string> &keys)
{
    auto instance = proxy_->GetInstance();
    if (instance == nullptr) {
        return E_INNER_ERROR;
    }
    int errCode = E_OK;
    auto &observers = observers_[mode];
    for (auto observer = observers.begin(); observer != observers.end();) {
        if (callback == nullptr || JSUtils::Equals(env_, callback, (*observer)->GetCallback())) {
            int status = instance->Unsubscribe(*observer, mode, keys);
            if (status == E_OK) {
                (*observer)->ClearCallback();
                observer = observers.erase(observer);
                continue;
            }
            errCode = status;
        }
        ++observer;
    }

    return errCode;
}
} // namespace OHOS::Sendable::JSPreferences

/*
 * Copyright (c) 2024 Huawei Device Co., Ltd.
 * Licensed under the Apache License, Version 2.0 (the "License");
 * you may not use this file except in compliance with the License.
 * You may obtain a copy of the License at
 *
 * http://www.apache.org/licenses/LICENSE-2.0
 *
 * Unless required by applicable law or agreed to in writing, software
 * distributed under the License is distributed on an "AS IS" BASIS,
 * WITHOUT WARRANTIES OR CONDITIONS OF ANY KIND, either express or implied.
 * See the License for the specific language governing permissions and
 * limitations under the License.
 */
#include <map>
#include <thread>
#include "preferences_db_adapter.h"
#include "log_print.h"
#include "preferences_errno.h"
#include "preferences_file_operation.h"

namespace OHOS {
namespace NativePreferences {

void *PreferenceDbAdapter::gLibrary_ = NULL;

std::mutex PreferenceDbAdapter::apiMutex_;

GRD_APIInfo PreferenceDbAdapter::api_;

std::atomic<bool> PreferenceDbAdapter::isInit_ = false;

thread_local std::string PreferenceDbAdapter::eventInfo_;

#if !defined(WINDOWS_PLATFORM)
static const std::chrono::milliseconds WAIT_REPAIRE_TIMEOUT(5);
#endif

const char * const TABLENAME = "preferences_data";
const char * const TABLE_MODE = "{\"mode\" : \"kv\", \"indextype\" : \"hash\"}";
const char * const CONFIG_STR_PREFIX =
    "{\"pageSize\": 4, \"redoFlushByTrx\": 2, \"redoPubBufSize\": 256, \"maxConnNum\": 100, "
    "\"bufferPoolSize\": 1024, \"crcCheckEnable\": 0, \"bufferPoolPolicy\" : \"BUF_PRIORITY_INDEX\", ";
const char * const CONFIG_STR_BASE =
    "{\"pageSize\": 4, \"redoFlushByTrx\": 2, \"redoPubBufSize\": 256, \"maxConnNum\": 100, "
    "\"bufferPoolSize\": 1024, \"crcCheckEnable\": 0, \"bufferPoolPolicy\" : \"BUF_PRIORITY_INDEX\", "
    "\"sharedModeEnable\" : 1, \"MetaInfoBak\": 1}";
const int CREATE_COLLECTION_RETRY_TIMES = 2;
const int DB_REPAIR_RETRY_TIMES = 3;

void GRDDBApiInitEnhance(GRD_APIInfo &GRD_DBApiInfo)
{
#ifndef _WIN32
    GRD_DBApiInfo.DbOpenApi = (DBOpen)dlsym(PreferenceDbAdapter::gLibrary_, "GRD_DBOpen");
    GRD_DBApiInfo.DbCloseApi = (DBClose)dlsym(PreferenceDbAdapter::gLibrary_, "GRD_DBClose");
    GRD_DBApiInfo.DbCreateCollectionApi = (DBCreateCollection)dlsym(PreferenceDbAdapter::gLibrary_,
        "GRD_CreateCollection");
    GRD_DBApiInfo.DbDropCollectionApi = (DBDropCollection)dlsym(PreferenceDbAdapter::gLibrary_, "GRD_DropCollection");
    GRD_DBApiInfo.DbIndexPreloadApi = (DBIndexPreload)dlsym(PreferenceDbAdapter::gLibrary_, "GRD_IndexPreload");
    GRD_DBApiInfo.DbKvPutApi = (DBKvPut)dlsym(PreferenceDbAdapter::gLibrary_, "GRD_KVPut");
    GRD_DBApiInfo.DbKvGetApi = (DBKvGet)dlsym(PreferenceDbAdapter::gLibrary_, "GRD_KVGet");
    GRD_DBApiInfo.DbKvDelApi = (DBKvDel)dlsym(PreferenceDbAdapter::gLibrary_, "GRD_KVDel");
    GRD_DBApiInfo.DbKvFilterApi = (DBKvFilter)dlsym(PreferenceDbAdapter::gLibrary_, "GRD_KVFilter");
    GRD_DBApiInfo.NextApi = (ResultNext)dlsym(PreferenceDbAdapter::gLibrary_, "GRD_Next");
    GRD_DBApiInfo.GetValueApi = (GetValue)dlsym(PreferenceDbAdapter::gLibrary_, "GRD_GetValue");
    GRD_DBApiInfo.GetItemApi = (GetItem)dlsym(PreferenceDbAdapter::gLibrary_, "GRD_GetItem");
    GRD_DBApiInfo.GetItemSizeApi = (GetItemSize)dlsym(PreferenceDbAdapter::gLibrary_, "GRD_KVGetSize");
    GRD_DBApiInfo.FetchApi = (Fetch)dlsym(PreferenceDbAdapter::gLibrary_, "GRD_Fetch");
    GRD_DBApiInfo.FreeItemApi = (KVFreeItem)dlsym(PreferenceDbAdapter::gLibrary_, "GRD_KVFreeItem");
    GRD_DBApiInfo.FreeResultSetApi = (FreeResultSet)dlsym(PreferenceDbAdapter::gLibrary_, "GRD_FreeResultSet");
    GRD_DBApiInfo.DbRepairApi = (DBRepair)dlsym(PreferenceDbAdapter::gLibrary_, "GRD_DBRepair");
    GRD_DBApiInfo.DbGetConfigApi = (DBGetConfig)dlsym(PreferenceDbAdapter::gLibrary_, "GRD_GetConfig");
    GRD_DBApiInfo.DbSetEventCallbackApi = (DBSetEventCallback)dlsym(PreferenceDbAdapter::gLibrary_,
        "GRD_SetEventCallback");
#endif
}

const std::map<int, int> GRDErrnoMap = {
    { GRD_OK, E_OK },
    { GRD_NOT_SUPPORT, E_NOT_SUPPORTED },
    { GRD_OVER_LIMIT, E_DEFAULT_EXCEED_LENGTH_LIMIT },
    { GRD_INVALID_ARGS, E_INVALID_ARGS },
    { GRD_FAILED_MEMORY_ALLOCATE, E_OUT_OF_MEMORY },
    { GRD_FAILED_MEMORY_RELEASE, E_OUT_OF_MEMORY },
    { GRD_PERMISSION_DENIED, PERMISSION_DENIED },
    { GRD_NO_DATA, E_NO_DATA }
};

int TransferGrdErrno(int err)
{
    if (err > 0) {
        return err;
    }

    auto iter = GRDErrnoMap.find(err);
    if (iter != GRDErrnoMap.end()) {
        return iter->second;
    }

    return E_ERROR;
}

bool PreferenceDbAdapter::IsEnhandceDbEnable()
{
    return PreferenceDbAdapter::gLibrary_ != nullptr;
}

GRD_APIInfo& PreferenceDbAdapter::GetApiInstance()
{
    if (PreferenceDbAdapter::isInit_) {
        return PreferenceDbAdapter::api_;
    }
    ApiInit();
    return PreferenceDbAdapter::api_;
}

void PreferenceDbAdapter::ApiInit()
{
    if (PreferenceDbAdapter::isInit_) {
        return;
    }
    std::lock_guard<std::mutex> lck(PreferenceDbAdapter::apiMutex_);
    if (PreferenceDbAdapter::isInit_) {
        return;
    }
    PreferenceDbAdapter::gLibrary_ = DBDlOpen();
    if (PreferenceDbAdapter::gLibrary_ != nullptr) {
        GRDDBApiInitEnhance(PreferenceDbAdapter::api_);
    } else {
        LOG_DEBUG("use default db kernel");
    }
    PreferenceDbAdapter::isInit_ = true;
    PreferenceDbAdapter::RegisterDbEventCallback();
    return;
}

std::string PreferenceDbAdapter::GetDbEventInfo()
{
    std::string info = PreferenceDbAdapter::eventInfo_;
    eventInfo_ = "";
    return info;
}

void PreferenceDbAdapter::DbEventCallback(void *callbackContext, const char *eventInfo)
{
    (void)callbackContext;
    if (eventInfo != NULL) {
        PreferenceDbAdapter::eventInfo_ = eventInfo;
    }
}

void PreferenceDbAdapter::RegisterDbEventCallback()
{
    if (PreferenceDbAdapter::GetApiInstance().DbSetEventCallbackApi == nullptr) { // LCOV_EXCL_BR_LINE
        LOG_ERROR("api load failed:DbSetEventCallbackApi");
        return;
    }
    int errCode = PreferenceDbAdapter::GetApiInstance().DbSetEventCallbackApi(nullptr, GRD_EVENT_CORRUPTION,
        &PreferenceDbAdapter::DbEventCallback);
    if (errCode != GRD_OK) { // LCOV_EXCL_BR_LINE
        LOG_ERROR("set event callback failed, errCode: %{public}d", errCode);
    }
}

PreferencesDb::PreferencesDb()
{
}

PreferencesDb::~PreferencesDb()
{
    if (db_ != nullptr || PreferenceDbAdapter::GetApiInstance().DbCloseApi != nullptr) {
        PreferenceDbAdapter::GetApiInstance().DbCloseApi(db_, GRD_DB_CLOSE_IGNORE_ERROR);
        db_ = nullptr;
        LOG_DEBUG("destructor: calling close db.");
    } else {
        LOG_DEBUG("destructor: db closed before or dbClose api not loaded, db closed before ? %{public}d.",
            db_ == nullptr);
    }
}

ReportParam PreferencesDb::GetReportParam(const std::string &info, uint32_t errCode)
{
    ReportParam reportParam = {
        bundleName_,
        ENHANCE_DB,
        ExtractFileName(dbPath_),
        errCode,
        errno,
        info};
    return reportParam;
}

int PreferencesDb::CloseDb()
{
    if (db_ != nullptr) {
        if (PreferenceDbAdapter::GetApiInstance().DbCloseApi == nullptr) {
            LOG_ERROR("api load failed: DbCloseApi");
            return E_ERROR;
        }
        int errCode = PreferenceDbAdapter::GetApiInstance().DbCloseApi(db_, GRD_DB_CLOSE_IGNORE_ERROR);
        if (errCode != E_OK) {
            LOG_ERROR("close db failed, errcode=%{public}d, file: %{public}s", errCode,
                ExtractFileName(dbPath_).c_str());
            return TransferGrdErrno(errCode);
        }
        LOG_INFO("db has been closed.");
        db_ = nullptr;
        return E_OK;
    }
    LOG_INFO("CloseDb: DB closed before.");
    return E_OK;
}

int PreferencesDb::CreateCollection()
{
    if (PreferenceDbAdapter::GetApiInstance().DbCreateCollectionApi == nullptr) {
        LOG_ERROR("api load failed: DbCreateCollectionApi");
        return E_ERROR;
    }
    int errCode = PreferenceDbAdapter::GetApiInstance().DbCreateCollectionApi(db_, TABLENAME,
        TABLE_MODE, 0);
    if (errCode != GRD_OK) {
        LOG_ERROR("rd create table failed:%{public}d", errCode);
    }
    return TransferGrdErrno(errCode);
}

std::string PreferencesDb::BuildConfigStr() const
{
    if (!hasCacheSize_) {
        return CONFIG_STR_BASE;
    }
    if (cacheSize_ > 0) {
        return std::string(CONFIG_STR_PREFIX)
            + "\"sharedModeEnable\" : 1, \"MetaInfoBak\": 1, "
            "\"mapFileSize\": " + std::to_string(cacheSize_) + "}";
    }
    // mapFileSize == 0: disable map file and shared mode
    return std::string(CONFIG_STR_PREFIX)
        + "\"sharedModeEnable\" : 0, \"MetaInfoBak\": 1}";
}

int PreferencesDb::OpenDb(bool isNeedRebuild)
{
    if (PreferenceDbAdapter::GetApiInstance().DbOpenApi == nullptr) {
        LOG_ERROR("api load failed: DbOpenApi");
        return E_ERROR;
    }
    uint32_t flag = GRD_DB_OPEN_CREATE;
    if (isNeedRebuild) {
        flag |= GRD_DB_OPEN_CHECK;
    }
    std::string configStr = BuildConfigStr();
    int errCode = PreferenceDbAdapter::GetApiInstance().DbOpenApi(dbPath_.c_str(), configStr.c_str(), flag, &db_);
    if (errCode != GRD_OK) {
        // log outside
        std::string errMsg = isNeedRebuild ? "open db failed with open_create | open_check" :
                "open db failed with open_create";
        LOG_ERROR("%{public}s, errCode: %{public}d, isRebuild:%{public}d", errMsg.c_str(), errCode, isNeedRebuild);
    }
    return errCode;
}

int PreferencesDb::RepairDb()
{
    if (PreferenceDbAdapter::GetApiInstance().DbRepairApi == nullptr) {
        LOG_ERROR("api load failed: DbRepairApi");
        return E_ERROR;
    }
    std::string configStr = BuildConfigStr();
    int errCode = PreferenceDbAdapter::GetApiInstance().DbRepairApi(dbPath_.c_str(), configStr.c_str());
    if (errCode != GRD_OK) {
        LOG_ERROR("repair db failed, errCode: %{public}d", errCode);
    }
    return errCode;
}

int PreferencesDb::TryRepairAndRebuild(int openCode)
{
    LOG_ERROR("db corrupted, errCode: %{public}d, begin to rebuild, db: %{public}s", openCode,
        ExtractFileName(dbPath_).c_str());
    int retryTimes = DB_REPAIR_RETRY_TIMES;
    int innerErr = GRD_OK;
    do {
        innerErr = RepairDb();
        if (innerErr == GRD_OK) {
            LOG_INFO("db repair success");
            return innerErr;
        } else if (innerErr == GRD_DB_BUSY) {
            LOG_ERROR("db repair failed, busy, retry times : %{public}d, errCode: %{public}d",
                (DB_REPAIR_RETRY_TIMES - retryTimes + 1), innerErr);
#if !defined(WINDOWS_PLATFORM)
            std::this_thread::sleep_for(WAIT_REPAIRE_TIMEOUT);
#endif
        } else {
            // other error, break to rebuild
            LOG_ERROR("db repair failed: %{public}d, begin to rebuild", innerErr);
            break;
        }
        retryTimes--;
    } while (retryTimes > 0);

    innerErr = OpenDb(true);
    if (innerErr == GRD_OK || innerErr == GRD_REBUILD_DATABASE) {
        LOG_INFO("rebuild db success, errCode: %{public}d", innerErr);
        return GRD_OK;
    }
    LOG_ERROR("rebuild db failed, errCode: %{public}d, file: %{public}s", innerErr, ExtractFileName(dbPath_).c_str());
    return innerErr;
}

int PreferencesDb::Init(const std::string &dbPath, const std::string &bundleName,
    uint32_t cacheSize, bool hasCacheSize)
{
    if (db_ != nullptr) {
        LOG_DEBUG("Init: already init.");
        return E_OK;
    }
    if (PreferenceDbAdapter::GetApiInstance().DbIndexPreloadApi == nullptr) {
        LOG_ERROR("api load failed: DbIndexPreloadApi");
        return E_ERROR;
    }
    dbPath_ = dbPath + ".db";
    bundleName_ = bundleName;
    cacheSize_ = cacheSize;
    hasCacheSize_ = hasCacheSize;
    int errCode = OpenDb(false);
    if (errCode == GRD_DATA_CORRUPTED) {
        std::string info = PreferenceDbAdapter::GetDbEventInfo();
        PreferencesDfxManager::Report(GetReportParam((info.empty() ? "db corrupted" : info), errCode),
            EVENT_NAME_DB_CORRUPTED);
        int innerErr = TryRepairAndRebuild(errCode);
        if (innerErr != GRD_OK) {
            // log inside
            return TransferGrdErrno(innerErr);
        }
        ReportParam param = GetReportParam("db repair success", GRD_OK);
        param.errnoCode = 0;
        PreferencesDfxManager::Report(param, EVENT_NAME_DB_CORRUPTED);
    } else if (errCode != GRD_OK) {
        LOG_ERROR("db open failed, errCode: %{public}d", errCode);
        return TransferGrdErrno(errCode);
    }

    errCode = CreateCollection();
    if (errCode != E_OK) {
        LOG_ERROR("create collection failed when init: %{public}d, but ignored.", errCode);
        // ignore create collection error
    }

    errCode = TransferGrdErrno(PreferenceDbAdapter::GetApiInstance().DbIndexPreloadApi(db_, TABLENAME));
    if (errCode != E_OK) {
        LOG_ERROR("Init: Index preload FAILED %{public}d", errCode);
        return errCode;
    }
    return errCode;
}

int PreferencesDb::Put(const std::vector<uint8_t> &key, const std::vector<uint8_t> &value)
{
    if (db_ == nullptr) {
        LOG_ERROR("Put failed, db has been closed.");
        return E_ALREADY_CLOSED;
    } else if (PreferenceDbAdapter::GetApiInstance().DbKvPutApi == nullptr) {
        LOG_ERROR("api load failed: DbKvPutApi");
        return E_ERROR;
    }

    GRD_KVItemT innerKey = BlobToKvItem(key);
    GRD_KVItemT innerVal = BlobToKvItem(value);

    int retryTimes = CREATE_COLLECTION_RETRY_TIMES;
    int ret = E_OK;
    do {
        ret = PreferenceDbAdapter::GetApiInstance().DbKvPutApi(db_, TABLENAME, &innerKey, &innerVal);
        if (ret == GRD_UNDEFINED_TABLE) {
            LOG_INFO("CreateCollection called when Put, file: %{public}s", ExtractFileName(dbPath_).c_str());
            (void)CreateCollection();
        } else {
            if (ret == GRD_OK) {
                return TransferGrdErrno(ret);
            } else {
                LOG_ERROR("rd put failed:%{public}d", ret);
                return TransferGrdErrno(ret);
            }
        }
        retryTimes--;
    } while (retryTimes > 0);

    return TransferGrdErrno(ret);
}

int PreferencesDb::Delete(const std::vector<uint8_t> &key)
{
    if (db_ == nullptr) {
        LOG_ERROR("Delete failed, db has been closed.");
        return E_ALREADY_CLOSED;
    } else if (PreferenceDbAdapter::GetApiInstance().DbKvDelApi == nullptr) {
        LOG_ERROR("api load failed: DbKvDelApi");
        return E_ERROR;
    }

    GRD_KVItemT innerKey = BlobToKvItem(key);

    int retryTimes = CREATE_COLLECTION_RETRY_TIMES;
    int ret = E_OK;
    do {
        ret = PreferenceDbAdapter::GetApiInstance().DbKvDelApi(db_, TABLENAME, &innerKey);
        if (ret == GRD_UNDEFINED_TABLE) {
            LOG_INFO("CreateCollection called when Delete, file: %{public}s", ExtractFileName(dbPath_).c_str());
            (void)CreateCollection();
        } else {
            if (ret == E_OK) {
                return TransferGrdErrno(ret);
            } else {
                LOG_ERROR("rd delete failed:%{public}d", ret);
                return TransferGrdErrno(ret);
            }
        }
        retryTimes--;
    } while (retryTimes > 0);

    return TransferGrdErrno(ret);
}

int PreferencesDb::Get(const std::vector<uint8_t> &key, std::vector<uint8_t> &value)
{
    if (db_ == nullptr) {
        LOG_ERROR("Get failed, db has been closed.");
        return E_ALREADY_CLOSED;
    } else if (PreferenceDbAdapter::GetApiInstance().DbKvGetApi == nullptr ||
        PreferenceDbAdapter::GetApiInstance().FreeItemApi == nullptr) {
        LOG_ERROR("api load failed: DbKvGetApi or FreeItemApi");
        return E_ERROR;
    }

    GRD_KVItemT innerKey = BlobToKvItem(key);
    GRD_KVItemT innerVal = { NULL, 0 };

    int retryTimes = CREATE_COLLECTION_RETRY_TIMES;
    int ret = GRD_OK;
    do {
        ret = PreferenceDbAdapter::GetApiInstance().DbKvGetApi(db_, TABLENAME, &innerKey, &innerVal);
        if (ret == GRD_UNDEFINED_TABLE) {
            LOG_INFO("CreateCollection called when Get, file: %{public}s", ExtractFileName(dbPath_).c_str());
            (void)CreateCollection();
        } else {
            if (ret == GRD_OK) {
                break;
            }
            if (ret != GRD_NO_DATA) {
                LOG_ERROR("rd get failed:%{public}d", ret);
            }
            return TransferGrdErrno(ret);
        }
        retryTimes--;
    } while (retryTimes > 0);

    if (retryTimes == 0) {
        return TransferGrdErrno(ret);
    }
    value.resize(innerVal.dataLen);
    value = KvItemToBlob(innerVal);
    (void)PreferenceDbAdapter::GetApiInstance().FreeItemApi(&innerVal);
    return TransferGrdErrno(ret);
}

int PreferencesDb::GetAllInner(std::list<std::pair<std::vector<uint8_t>, std::vector<uint8_t>>> &data,
    GRD_ResultSet *resultSet)
{
    int ret = E_OK;
    while (TransferGrdErrno(PreferenceDbAdapter::GetApiInstance().NextApi(resultSet)) == E_OK) {
        std::pair<std::vector<uint8_t>, std::vector<uint8_t>> dataItem;
        uint32_t keySize = 0;
        uint32_t valueSize = 0;
        ret = PreferenceDbAdapter::GetApiInstance().GetItemSizeApi(resultSet, &keySize, &valueSize);
        if (ret != GRD_OK) {
            LOG_ERROR("ger reulstSet kv size failed %{public}d", ret);
            return TransferGrdErrno(ret);
        }
        dataItem.first.resize(keySize);
        dataItem.second.resize(valueSize);
        ret = PreferenceDbAdapter::GetApiInstance().GetItemApi(resultSet, dataItem.first.data(),
            dataItem.second.data());
        if (ret != E_OK) {
            LOG_ERROR("ger reulstSet failed %{public}d", ret);
            return TransferGrdErrno(ret);
        }
        data.emplace_back(std::move(dataItem));
    }
    return TransferGrdErrno(ret);
}

static inline bool IsApiValid()
{
    auto& apiInstance = PreferenceDbAdapter::GetApiInstance();
    return (apiInstance.DbKvFilterApi != nullptr && apiInstance.NextApi != nullptr &&
        apiInstance.GetItemSizeApi != nullptr && apiInstance.GetItemApi != nullptr &&
        apiInstance.FreeResultSetApi != nullptr);
}

int PreferencesDb::GetAll(std::list<std::pair<std::vector<uint8_t>, std::vector<uint8_t>>> &data)
{
    if (db_ == nullptr) {
        LOG_ERROR("GetAll failed, db has been closed.");
        return E_ALREADY_CLOSED;
    }
    if (!IsApiValid()) {
        LOG_ERROR("api load failed when get all");
        return E_ERROR;
    }

    GRD_FilterOptionT param;
    param.mode = KV_SCAN_ALL;
    GRD_ResultSet *resultSet = nullptr;

    int retryTimes = CREATE_COLLECTION_RETRY_TIMES;
    int ret = E_OK;

    do {
        ret = PreferenceDbAdapter::GetApiInstance().DbKvFilterApi(db_, TABLENAME, &param, &resultSet);
        if (ret == GRD_UNDEFINED_TABLE) {
            LOG_INFO("CreateCollection called when GetAll, file: %{public}s", ExtractFileName(dbPath_).c_str());
            (void)CreateCollection();
        } else if (ret == GRD_OK) {
            int innerErr = GetAllInner(data, resultSet); // log inside when failed
            PreferenceDbAdapter::GetApiInstance().FreeResultSetApi(resultSet);
            return innerErr;
        } else {
            LOG_ERROR("rd kv filter failed:%{public}d", ret);
            return TransferGrdErrno(ret);
        }
        retryTimes--;
    } while (retryTimes > 0);

    return TransferGrdErrno(ret);
}

int PreferencesDb::DropCollection()
{
    if (db_ == nullptr) {
        LOG_ERROR("DropCollection failed, db has been closed.");
        return E_ALREADY_CLOSED;
    } else if (PreferenceDbAdapter::GetApiInstance().DbDropCollectionApi == nullptr) {
        LOG_ERROR("api load failed: DbDropCollectionApi");
        return E_ERROR;
    }

    int errCode = PreferenceDbAdapter::GetApiInstance().DbDropCollectionApi(db_, TABLENAME, 0);
    if (errCode != E_OK) {
        LOG_ERROR("rd drop collection failed:%{public}d", errCode);
    }
    return TransferGrdErrno(errCode);
}

GRD_KVItemT PreferencesDb::BlobToKvItem(const std::vector<uint8_t> &blob)
{
    return {
        .data = (void *)&blob[0],
        .dataLen = (uint32_t)blob.size()
    };
}

std::vector<uint8_t> PreferencesDb::KvItemToBlob(GRD_KVItemT &item)
{
    return std::vector<uint8_t>(static_cast<uint8_t *>(item.data),
        static_cast<uint8_t *>(item.data) + item.dataLen);
}

int PreferencesDb::GetKernelDataVersion(int64_t &dataVersion)
{
    if (db_ == nullptr) {
        LOG_ERROR("Get kernel data version failed, db has been closed.");
        return E_ALREADY_CLOSED;
    } else if (PreferenceDbAdapter::GetApiInstance().DbGetConfigApi == nullptr) {
        LOG_ERROR("api load failed: DbGetConfigApi");
        return E_ERROR;
    }

    GRD_DbValueT kernelDataVersion = PreferenceDbAdapter::GetApiInstance().DbGetConfigApi(db_,
        GRD_ConfigTypeE::GRD_CONFIG_DATA_VERSION);
    if (kernelDataVersion.type != GRD_DbDataTypeE::GRD_DB_DATATYPE_INTEGER) {
        LOG_ERROR("get wrong data version type: %d", kernelDataVersion.type);
        return E_ERROR;
    }

    dataVersion = kernelDataVersion.value.longValue;
    return E_OK;
}
} // End of namespace NativePreferences
} // End of namespace OHOS
/*
 * Copyright (c) 2025 Huawei Device Co., Ltd.
 * Licensed under the Apache License, Version 2.0 (the "License");
 * you may not use this file except in compliance with the License.
 * You may obtain a copy of the License at
 *
 *     http://www.apache.org/licenses/LICENSE-2.0
 *
 * Unless required by applicable law or agreed to in writing, software
 * distributed under the License is distributed on an "AS IS" BASIS,
 * WITHOUT WARRANTIES OR CONDITIONS OF ANY KIND, either express or implied.
 * See the License for the specific language governing permissions and
 * limitations under the License.
 */

#include "ani_common_utils.h"

#include "log_print.h"
#include "securec.h"

namespace OHOS {
namespace PreferencesEtsKit {
namespace EtsUtils {
using namespace OHOS::NativePreferences;
using PreferencesValue = OHOS::NativePreferences::PreferencesValue;

static constexpr const char* CLASS_NAME_DOUBLE = "std.core.Double";
static constexpr const char* CLASS_NAME_LONG = "std.core.Long";
static constexpr const char* CLASS_NAME_BOOLEAN = "std.core.Boolean";
static constexpr const char* CLASS_NAME_UINT8_ARRAY = "escompat.Uint8Array";
static constexpr const char* CLASS_NAME_ARRAY = "std.core.Array";
static constexpr const char* CLASS_NAME_RRECORD = "std.core.Record";
static constexpr const char* CLASS_NAME_JSON = "std.core.JSON";

static constexpr const char* METHOD_NAME_STRINGIFY = "stringify";
static constexpr const char* METHOD_NAME_CONSTRUCTOR = "<ctor>";
static constexpr const char* METHOD_NAME_SET = "$_set";