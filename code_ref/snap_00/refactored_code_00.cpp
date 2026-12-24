/*
 * Copyright (c) 2026 Huawei Device Co., Ltd.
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

#include "data_fabric_address_napi.h"

#ifdef ARKDATA_DATA_FABRIC_ADDRESS_ENABLE
#include "data_fabric_address_api_helper.h"
#include "data_fabric_address_client.h"
#endif // ARKDATA_DATA_FABRIC_ADDRESS_ENABLE

#include "data_fabric_address_errors.h"

#undef LOG_TAG
#define LOG_TAG "DataFabricAddressNapi"

namespace OHOS {
namespace DataFabricAddress {
#ifdef ARKDATA_DATA_FABRIC_ADDRESS_ENABLE
std::mutex DataFabricAddressNapi::g_instancesMutex;
std::unordered_map<napi_env, std::weak_ptr<DataFabricAddressNapi>> DataFabricAddressNapi::g_napiInstances;

constexpr size_t NAPI_ARG_COUNT_NO_CALLBACK = 1;
constexpr size_t NAPI_ARG_COUNT_WITH_CALLBACK = 2;
constexpr double DEFAULT_DOUBLE_ZERO_VALUE = 0.0;
constexpr const char* ARGS_ATTR_SCENARIO_TYPE = "scenarioType";
constexpr const char* ARGS_ATTR_REFERENCE_LOCATION_INFO = "locationInfo";
constexpr const char* ARGS_ATTR_ACTION_TYPE = "actionType";
constexpr const char* ARGS_ATTR_REFERENCE_POINTS = "points";
constexpr const char* ARGS_ATTR_LABEL_NAME = "label";
constexpr const char* ARGS_ATTR_COORDINATE_SYSTEM_NAME = "coordinateSystemName";
constexpr const char* ARGS_ATTR_LOCATION_POINT = "locationPoint";
constexpr const char* ARGS_ATTR_LATITUDE = "latitude";
constexpr const char* ARGS_ATTR_LONGITUDE = "longitude";
const std::vector<std::string> EXPECTED_STATIC_ARG_TYPES_R1 = { "object", "function" };
const std::vector<std::string> EXPECTED_STATIC_ARG_TYPES_R2 = { "object" };
#endif // ARKDATA_DATA_FABRIC_ADDRESS_ENABLE

constexpr const char* ENUM_ATTR_SCENARIO_NAVIGATION_COMMUTE = "SCENARIO_NAVIGATION_COMMUTE";
constexpr const char* ENUM_ATTR_ACTION_SUBSCRIPTION = "SUBSCRIPTION";
constexpr const char* ENUM_ATTR_ACTION_UPDATE = "UPDATE";
constexpr const char* ENUM_ATTR_LABEL_HOME = "HOME";
constexpr const char* ENUM_ATTR_LABEL_COMPANY = "COMPANY";
constexpr const char* ENUM_ATTR_COORDINATE_SYSTEM_WGS84 = "WGS84";
constexpr const char* ENUM_ATTR_COORDINATE_SYSTEM_GCJ02 = "GCJ02";
constexpr const char* ENUM_ATTR_STATUS_CODE_SUCCESS = "SUCCESS";
constexpr const char* ENUM_ATTR_STATUS_CODE_FAILURE = "FAILURE";

napi_value DataFabricAddressNapi::Init(napi_env env, napi_value exports)
{
    LOG_INFO("DataFabricAddressNapi Init enter.");
    napi_property_descriptor desc[] = {
        DECLARE_NAPI_STATIC_FUNCTION("onDataFabricAddress", OnDataFabricAddress),
        DECLARE_NAPI_STATIC_FUNCTION("offDataFabricAddress", OffDataFabricAddress),
    };

    NAPI_CALL(env, napi_define_properties(env, exports, sizeof(desc) / sizeof(desc[0]), desc));
#ifdef ARKDATA_DATA_FABRIC_ADDRESS_ENABLE
    if (GetOrCreateInstance(env, exports) == nullptr) {
        LOG_ERROR("Failed to create napi instance in Init.");
    }
#endif // ARKDATA_DATA_FABRIC_ADDRESS_ENABLE
    DefineBusinessScenario(env, exports);
    DefineActionType(env, exports);
    DefineLabelName(env, exports);
    DefineCoordinateSystemName(env, exports);
    DefineStatusCode(env, exports);
    return exports;
}

napi_value DataFabricAddressNapi::OnDataFabricAddress(napi_env env, napi_callback_info info)
{
    LOG_INFO("OnDataFabricAddress enter.");
#ifdef ARKDATA_DATA_FABRIC_ADDRESS_ENABLE
    size_t argc = NAPI_ARG_COUNT_WITH_CALLBACK;
    napi_value args[NAPI_ARG_COUNT_WITH_CALLBACK] = { nullptr };
    void *data = nullptr;
    NAPI_CALL(env, napi_get_cb_info(env, info, &argc, args, nullptr, &data));
    if (argc != NAPI_ARG_COUNT_WITH_CALLBACK) {
        ThrowErr(env, NativePreferences::PARAMETER_EXCEPTION, "Wrong number of arguments.");
        return nullptr;
    }
    if (!ValidateArgsType(env, args, argc, EXPECTED_STATIC_ARG_TYPES_R1)) {
        ThrowErr(env, NativePreferences::PARAMETER_EXCEPTION, "Valid arguments type failed.");
        return nullptr;
    }
    DataFabricAddressParams inputParams;
    if (!CheckInputParams(env, args[0], inputParams)) {
        ThrowErr(env, NativePreferences::PARAMETER_EXCEPTION, "Check input params failed.");
        return nullptr;
    }
    if (!DoSubscribe(env, args[1], inputParams)) {
        return nullptr;
    }
    napi_value result = nullptr;
    NAPI_CALL(env, napi_get_undefined(env, &result));
    LOG_INFO("OnDataFabricAddress exit.");
    return result;
#else
    ThrowErr(env, NativePreferences::DEVICE_EXCEPTION, "Device not supported the interface OnDataFabricAddress.");
    return nullptr;
#endif // ARKDATA_DATA_FABRIC_ADDRESS_ENABLE
}

napi_value DataFabricAddressNapi::OffDataFabricAddress(napi_env env, napi_callback_info info)
{
    LOG_INFO("OffDataFabricAddress enter.");
#ifdef ARKDATA_DATA_FABRIC_ADDRESS_ENABLE
    size_t argc = NAPI_ARG_COUNT_WITH_CALLBACK;
    napi_value args[NAPI_ARG_COUNT_WITH_CALLBACK] = { nullptr };
    void *data = nullptr;
    NAPI_CALL(env, napi_get_cb_info(env, info, &argc, args, nullptr, &data));
    LOG_INFO("OffDataFabricAddress argc=%{public}zu", argc);
    if (argc < NAPI_ARG_COUNT_NO_CALLBACK || argc > NAPI_ARG_COUNT_WITH_CALLBACK) {
        ThrowErr(env, NativePreferences::PARAMETER_EXCEPTION, "Wrong number of arguments.");
        return nullptr;
    }
    if (!ValidateArgsType(env, args, NAPI_ARG_COUNT_NO_CALLBACK, EXPECTED_STATIC_ARG_TYPES_R2)) {
        ThrowErr(env, NativePreferences::PARAMETER_EXCEPTION, "Valid arguments type failed.");
        return nullptr;
    }
    DataFabricAddressParams inputParams;
    if (!CheckInputParams(env, args[0], inputParams)) {
        ThrowErr(env, NativePreferences::PARAMETER_EXCEPTION, "Check input params failed.");
        return nullptr;
    }
    napi_value callback = nullptr;
    if (argc == NAPI_ARG_COUNT_WITH_CALLBACK) {
        napi_valuetype valueType = napi_undefined;
        if (napi_typeof(env, args[1], &valueType) != napi_ok) {
            ThrowErr(env, NativePreferences::INTERNAL_EXCEPTION, "Get callback type failed.");
            return nullptr;
        }
        if (valueType == napi_function) {
            callback = args[1];
        } else {
            LOG_INFO("The input callback is not a function, treat it as not passed.");
        }
    }
    if (!DoUnsubscribe(env, callback, inputParams)) {
        return nullptr;
    }
    napi_value result = nullptr;
    NAPI_CALL(env, napi_get_undefined(env, &result));
    LOG_INFO("OffDataFabricAddress exit.");
    return result;
#else
    ThrowErr(env, NativePreferences::DEVICE_EXCEPTION, "Device not supported the interface OffDataFabricAddress.");
    return nullptr;
#endif // ARKDATA_DATA_FABRIC_ADDRESS_ENABLE
}

void DataFabricAddressNapi::DefineBusinessScenario(napi_env env, napi_value exports)
{
    napi_value scenarioType = nullptr;
    napi_status status = napi_create_object(env, &scenarioType);
    if (status != napi_ok) {
        LOG_ERROR("Failed to create scenarioType object.");
        return;
    }
    SetInt32Property(env, scenarioType, static_cast<int32_t>(BusinessScenario::SCENARIO_NAVIGATION_COMMUTE),
        ENUM_ATTR_SCENARIO_NAVIGATION_COMMUTE);
    SetPropertyName(env, exports, "BusinessScenario", scenarioType);
}

void DataFabricAddressNapi::DefineActionType(napi_env env, napi_value exports)
{
    napi_value actionType = nullptr;
    napi_status status = napi_create_object(env, &actionType);
    if (status != napi_ok) {
        LOG_ERROR("Failed to create actionType object.");
        return;
    }
    SetInt32Property(env, actionType, static_cast<int32_t>(ActionType::SUBSCRIPTION), ENUM_ATTR_ACTION_SUBSCRIPTION);
    SetInt32Property(env, actionType, static_cast<int32_t>(ActionType::UPDATE), ENUM_ATTR_ACTION_UPDATE);
    SetPropertyName(env, exports, "ActionType", actionType);
}

void DataFabricAddressNapi::DefineLabelName(napi_env env, napi_value exports)
{
    napi_value labelName = nullptr;
    napi_status status = napi_create_object(env, &labelName);
    if (status != napi_ok) {
        LOG_ERROR("Failed to create labelName object.");
        return;
    }
    SetStringProperty(env, labelName, ENUM_ATTR_LABEL_HOME, ENUM_ATTR_LABEL_HOME);
    SetStringProperty(env, labelName, ENUM_ATTR_LABEL_COMPANY, ENUM_ATTR_LABEL_COMPANY);
    SetPropertyName(env, exports, "LabelName", labelName);
}

void DataFabricAddressNapi::DefineCoordinateSystemName(napi_env env, napi_value exports)
{
    napi_value coordinateSystemName = nullptr;
    napi_status status = napi_create_object(env, &coordinateSystemName);
    if (status != napi_ok) {
        LOG_ERROR("Failed to create coordinateSystemName object.");
        return;
    }
    SetStringProperty(env, coordinateSystemName, ENUM_ATTR_COORDINATE_SYSTEM_WGS84, ENUM_ATTR_COORDINATE_SYSTEM_WGS84);
    SetStringProperty(env, coordinateSystemName, ENUM_ATTR_COORDINATE_SYSTEM_GCJ02, ENUM_ATTR_COORDINATE_SYSTEM_GCJ02);
    SetPropertyName(env, exports, "CoordinateSystemName", coordinateSystemName);
}

void DataFabricAddressNapi::DefineStatusCode(napi_env env, napi_value exports)
{
    napi_value statusCode = nullptr;
    napi_status status = napi_create_object(env, &statusCode);
    if (status != napi_ok) {
        LOG_ERROR("Failed to create statusCode object.");
        return;
    }
    SetInt32Property(env, statusCode, static_cast<int32_t>(StatusCode::SUCCESS), ENUM_ATTR_STATUS_CODE_SUCCESS);
    SetInt32Property(env, statusCode, static_cast<int32_t>(StatusCode::FAILURE), ENUM_ATTR_STATUS_CODE_FAILURE);
    SetPropertyName(env, exports, "StatusCode", statusCode);
}

void DataFabricAddressNapi::SetPropertyName(napi_env env, napi_value targetObj,
    const char *propName, napi_value propValue)
{
    napi_status status = napi_set_named_property(env, targetObj, propName, propValue);
    if (status != napi_ok) {
        LOG_ERROR("Failed to call napi_set_named_property.");
    }
}

void DataFabricAddressNapi::SetInt32Property(napi_env env, napi_value targetObj,
    int32_t value, const char *propName)
{
    napi_value prop = nullptr;
    napi_status status = napi_create_int32(env, value, &prop);
    if (status != napi_ok) {
        LOG_ERROR("Failed to call napi_create_int32.");
        return;
    }
    SetPropertyName(env, targetObj, propName, prop);
}

void DataFabricAddressNapi::SetStringProperty(napi_env env, napi_value targetObj,
    const std::string &value, const char *propName)
{
    napi_value prop = nullptr;
    napi_status status = napi_create_string_utf8(env, value.c_str(), NAPI_AUTO_LENGTH, &prop);
    if (status != napi_ok) {
        LOG_ERROR("Failed to call napi_create_string_utf8.");
        return;
    }
    SetPropertyName(env, targetObj, propName, prop);
}

void DataFabricAddressNapi::ThrowErr(napi_env env, int32_t errorCode, const std::string& printMsg)
{
    LOG_ERROR("Business error, error code=%{public}d, error message=%{public}s", errorCode, printMsg.c_str());
    std::optional<std::string> msg = NativePreferences::DataFabricAddressErrors::GetErrMsg(errorCode);
    if (!msg) {
        LOG_ERROR("The error code=%{public}d is invalid, use default internal code.", errorCode);
        errorCode = NativePreferences::INTERNAL_EXCEPTION;
        msg = "Internal error in the API.";
    }
    napi_value error = CreateNapiError(env, errorCode, msg.value());
    napi_throw(env, error);
}

napi_value DataFabricAddressNapi::CreateNapiError(napi_env env, int32_t errorCode, const std::string& errorMsg)
{
    napi_value code = nullptr;
    NAPI_CALL(env, napi_create_int32(env, errorCode, &code));
    napi_value msg = nullptr;
    NAPI_CALL(env, napi_create_string_utf8(env, errorMsg.c_str(), NAPI_AUTO_LENGTH, &msg));
    napi_value businessError = nullptr;
    napi_create_error(env, nullptr, msg, &businessError);
    napi_set_named_property(env, businessError, "code", code);
    return businessError;
}

#ifdef ARKDATA_DATA_FABRIC_ADDRESS_ENABLE
bool DataFabricAddressNapi::ValidateArgsType(napi_env env, napi_value *args, size_t argc,
    const std::vector<std::string> &expectedTypes)
{
    napi_valuetype valueType = napi_undefined;
    if (argc != expectedTypes.size()) {
        LOG_ERROR("Wrong number of the input arguments, the input number=%{public}zu, "
            "the expected number=%{public}zu.", argc, expectedTypes.size());
        return false;
    }

    for (size_t i = 0; i < argc; ++i) {
        napi_status status = napi_typeof(env, args[i], &valueType);
        if (status != napi_ok) {
            LOG_ERROR("Failed to call napi_typeof.");
            return false;
        }
        std::string expectedType = expectedTypes[i];
        if ((expectedType == "object" && valueType != napi_object) ||
            (expectedType == "function" && valueType != napi_function)) {
            LOG_ERROR("Failed to check the input argument type.");
            return false;
        }
    }
    return true;
}

bool DataFabricAddressNapi::CheckInputParams(napi_env env, napi_value jsParams, DataFabricAddressParams& inputParams)
{
    int32_t scenarioType = 0;
    if (!ReadIntValueFromJs(env, jsParams, ARGS_ATTR_SCENARIO_TYPE, scenarioType)) {
        LOG_ERROR("Get scenario type from napi failed.");
        return false;
    }
    if (scenarioType != static_cast<int32_t>(BusinessScenario::SCENARIO_NAVIGATION_COMMUTE)) {
        LOG_ERROR("The scenario type is out of range for enum 'BusinessScenario'.");
        return false;
    }
    inputParams.scenarioType = static_cast<BusinessScenario>(scenarioType);
    if (!ReadReferenceLocationInfo(env, jsParams, inputParams.locationInfo)) {
        LOG_ERROR("Get reference location info failed.");
        return false;
    }
    return true;
}

bool DataFabricAddressNapi::ReadReferenceLocationInfo(napi_env env, napi_value jsParams,
    ReferenceLocationInfo& locationInfo)
{
    napi_value jsLocationInfo;
    napi_status status = napi_get_named_property(env, jsParams, ARGS_ATTR_REFERENCE_LOCATION_INFO, &jsLocationInfo);
    if (status != napi_ok) {
        LOG_ERROR("Get reference location info from napi failed.");
        return false;
    }
    int32_t actionValue = 0;
    if (!ReadIntValueFromJs(env, jsLocationInfo, ARGS_ATTR_ACTION_TYPE, actionValue)) {
        LOG_ERROR("Get action type from napi failed.");
        return false;
    }
    if (!NativePreferences::DataFabricAddressApiHelper::IsValidIntEnumValue(actionValue,
        static_cast<int32_t>(ActionType::SUBSCRIPTION), static_cast<int32_t>(ActionType::UPDATE))) {
        LOG_ERROR("The action type is out of range for enum 'ActionType'.");
        return false;
    }
    locationInfo.actionType = static_cast<ActionType>(actionValue);
    if (!ReadReferencePoints(env, jsLocationInfo, locationInfo.points)) {
        LOG_ERROR("Get reference points from napi failed.");
        return false;
    }
    return true;
}

bool DataFabricAddressNapi::ReadReferencePoints(napi_env env, napi_value jsLocationInfo,
    std::vector<LocationInfo>& points)
{
    napi_value jsReferencePoints;
    napi_status status = napi_get_named_property(env, jsLocationInfo, ARGS_ATTR_REFERENCE_POINTS, &jsReferencePoints);
    if (status != napi_ok) {
        LOG_ERROR("Get reference points info from napi failed.");
        return false;
    }
    bool isArray = false;
    status = napi_is_array(env, jsReferencePoints, &isArray);
    if (status != napi_ok || !isArray) {
        LOG_ERROR("Get reference points type from napi failed or the type is not array, isArray=%{public}s.",
            isArray ? "true" : "false");
        return false;
    }
    uint32_t pointCount = 0;
    status = napi_get_array_length(env, jsReferencePoints, &pointCount);
    if (status != napi_ok) {
        LOG_ERROR("Get reference points count from napi failed.");
        return false;
    }
    if (NativePreferences::DataFabricAddressApiHelper::IsPointsCountExceeds(pointCount)) {
        LOG_ERROR("The reference points count %{public}d exceeds max count.", pointCount);
        return false;
    }
    for (uint32_t i = 0; i < pointCount; i++) {
        napi_value jsLocationPointInfo;
        status = napi_get_element(env, jsReferencePoints, i, &jsLocationPointInfo);
        if (status != napi_ok) {
            LOG_ERROR("Get reference points element from napi failed.");
            return false;
        }
        LocationInfo locationPointInfo;
        if (!ReadReferencePointInfo(env, jsLocationPointInfo, locationPointInfo)) {
            LOG_ERROR("Read index %{public}d reference point failed.", i);
            return false;
        }
        points.push_back(locationPointInfo);
    }
    return true;
}

bool DataFabricAddressNapi::ReadReferencePointInfo(napi_env env, napi_value jsLocationInfo,
    LocationInfo& locationPointInfo)
{
    std::string labelName;
    if (!ReadStringValueFromJs(env, jsLocationInfo, ARGS_ATTR_LABEL_NAME, labelName)) {
        LOG_ERROR("Get label from napi failed.");
        return false;
    }
    if (!NativePreferences::DataFabricAddressTypes::LabelNameToType(labelName, locationPointInfo.labelType)) {
        LOG_ERROR("The label name is out of range for enum 'LabelName'.");
        return false;
    }
    std::string coordinateSystemName;
    if (!ReadStringValueFromJs(env, jsLocationInfo, ARGS_ATTR_COORDINATE_SYSTEM_NAME, coordinateSystemName)) {
        LOG_ERROR("Get coordinate system name from napi failed.");
        return false;
    }
    if (!NativePreferences::DataFabricAddressTypes::CoordinateSystemNameToType(coordinateSystemName,
        locationPointInfo.coordinateSystemType)) {
        LOG_ERROR("The coordinate system name is out of range for enum 'CoordinateSystemName'.");
        return false;
    }
    if (!ReadLocationPoint(env, jsLocationInfo, locationPointInfo.locationPoint)) {
        LOG_ERROR("Get location point failed.");
        return false;
    }
    return true;
}

bool DataFabricAddressNapi::ReadLocationPoint(napi_env env, napi_value jsParams, LocationPoint& locationPoint)
{
    napi_value jsLocationPoint;
    napi_status status = napi_get_named_property(env, jsParams, ARGS_ATTR_LOCATION_POINT, &jsLocationPoint);
    if (status != napi_ok) {
        LOG_ERROR("Get %{public}s from napi failed.", ARGS_ATTR_LOCATION_POINT);
        return false;
    }
    double latitude = DEFAULT_DOUBLE_ZERO_VALUE;
    if (!ReadDoubleValueFromJs(env, jsLocationPoint, ARGS_ATTR_LATITUDE, latitude)) {
        LOG_ERROR("Get latitude from napi failed.");
        return false;
    }
    double longitude = DEFAULT_DOUBLE_ZERO_VALUE;
    if (!ReadDoubleValueFromJs(env, jsLocationPoint, ARGS_ATTR_LONGITUDE, longitude)) {
        LOG_ERROR("Get longitude from napi failed.");
        return false;
    }
    if (!NativePreferences::DataFabricAddressApiHelper::IsValidLatLng(latitude, longitude)) {
        LOG_ERROR("Check the input latitude=%{private}.6f or longitude=%{private}.6f failed.", latitude, longitude);
        return false;
    }
    locationPoint.latitude = latitude;
    locationPoint.longitude = longitude;
    return true;
}

bool DataFabricAddressNapi::ReadIntValueFromJs(napi_env env, napi_value jsParams,
    const std::string& paramKey, int32_t& value)
{
    napi_value jsParam = nullptr;
    napi_status status = napi_get_named_property(env, jsParams, paramKey.c_str(), &jsParam);
    if (status != napi_ok) {
        LOG_ERROR("Get %{public}s from napi failed.", paramKey.c_str());
        return false;
    }
    status = napi_get_value_int32(env, jsParam, &value);
    if (status != napi_ok) {
        LOG_ERROR("Get %{public}s int value from napi failed.", paramKey.c_str());
        return false;
    }
    return true;
}

bool DataFabricAddressNapi::ReadDoubleValueFromJs(napi_env env, napi_value jsParams,
    const std::string& paramKey, double& value)
{
    napi_value jsParam = nullptr;
    napi_status status = napi_get_named_property(env, jsParams, paramKey.c_str(), &jsParam);
    if (status != napi_ok) {
        LOG_ERROR("Get %{public}s from napi failed.", paramKey.c_str());
        return false;
    }
    status = napi_get_value_double(env, jsParam, &value);
    if (status != napi_ok) {
        LOG_ERROR("Get %{public}s double value from napi failed.", paramKey.c_str());
        return false;
    }
    return true;
}

bool DataFabricAddressNapi::ReadStringValueFromJs(napi_env env, napi_value jsParams,
    const std::string& paramKey, std::string& value)
{
    napi_value jsParam = nullptr;
    napi_status status = napi_get_named_property(env, jsParams, paramKey.c_str(), &jsParam);
    if (status != napi_ok) {
        LOG_ERROR("Get %{public}s from napi failed.", paramKey.c_str());
        return false;
    }
    status = napi_get_value_string_utf8(env, jsParam, nullptr, 0, &value);
    if (status != napi_ok) {
        LOG_ERROR("Get %{public}s string value from napi failed.", paramKey.c_str());
        return false;
    }
    return true;
}
    }
    size_t strLen = 0;
    status = napi_get_value_string_utf8(env, jsParam, nullptr, 0, &strLen);
    if (status != napi_ok) {
        LOG_ERROR("Get %{public}s string length from napi failed.", paramKey.c_str());
        return false;
    }
    if (strLen == 0) {
        LOG_WARN("The %{public}s string length is zero.", paramKey.c_str());
        return true;
    }
    if (NativePreferences::DataFabricAddressApiHelper::IsStringLengthExceeds(strLen)) {
        LOG_ERROR("The %{public}s string length exceeds max length.", paramKey.c_str());
        return false;
    }
    std::vector<char> buf(strLen + 1);
    status = napi_get_value_string_utf8(env, jsParam, buf.data(), buf.size(), &strLen);
    if (status != napi_ok) {
        LOG_ERROR("Get %{public}s string value from napi failed.", paramKey.c_str());
        return false;
    }
    value = std::string(buf.data());
    return true;
}

bool DataFabricAddressNapi::DoSubscribe(napi_env env, napi_value callback,
    const DataFabricAddressParams& inputParams)
{
    LOG_INFO("DoSubscribe enter.");
    auto instance = TryGetExistingInstance(env);
    if (instance == nullptr) {
        ThrowErr(env, NativePreferences::INTERNAL_EXCEPTION, "Get napi instance failed.");
        return false;
    }
    int32_t result = instance->AddCallback(env, callback, inputParams);
    if (result != NativePreferences::RUN_OK) {
        ThrowErr(env, result, "Add callback to cache failed.");
        return false;
    }
    auto listener = std::make_shared<DataFabricAddressListener>(env, inputParams);
    result = DataFabricAddressClient::GetInstance().Subscribe(inputParams, listener);
    if (result != NativePreferences::RUN_OK) {
        instance->RollbackCallback(env, inputParams);
        ThrowErr(env, result, "Subscribe service failed.");
        return false;
    }
    LOG_INFO("DoSubscribe exit.");
    return true;
}

bool DataFabricAddressNapi::DoUnsubscribe(napi_env env, napi_value callback,
    const DataFabricAddressParams& inputParams)
{
    LOG_INFO("DoUnsubscribe enter.");
    auto instance = TryGetExistingInstance(env);
    if (instance == nullptr) {
        ThrowErr(env, NativePreferences::INTERNAL_EXCEPTION, "Get napi instance failed.");
        return false;
    }
    int32_t result = instance->CheckCallback(env, callback, inputParams);
    if (result != NativePreferences::RUN_OK) {
        ThrowErr(env, result, "Check callback before unsubscribe failed.");
        return false;
    }
    result = DataFabricAddressClient::GetInstance().Unsubscribe(inputParams);
    if (result != NativePreferences::RUN_OK) {
        ThrowErr(env, result, "Unsubscribe service failed.");
        return false;
    }
    instance->RemoveCallback(inputParams);
    LOG_INFO("DoUnsubscribe exit.");
    return true;
}

std::shared_ptr<DataFabricAddressNapi> DataFabricAddressNapi::GetOrCreateInstance(napi_env env, napi_value wrapTarget)
{
    LOG_INFO("GetOrCreateInstance enter.");
    auto instance = TryGetExistingInstance(env);
    if (instance != nullptr) {
        LOG_INFO("Has instance in g_napiInstances.");
        return instance;
    }

    auto sp = std::make_shared<DataFabricAddressNapi>();
    {
        std::lock_guard<std::mutex> lock(g_instancesMutex);
        auto it = g_napiInstances.find(env);
        if (it != g_napiInstances.end()) {
            auto exist = it->second.lock();
            if (exist) {
                LOG_INFO("The cache instance has been add by other thread.");
                return exist;
            }
            LOG_INFO("Update cache instance.");
            it->second = sp;
        } else {
            LOG_INFO("Add cache instance.");
            g_napiInstances.emplace(env, sp);
        }
    }

    auto *holder = new (std::nothrow) InstanceHolder{sp};
    if (holder == nullptr) {
        LOG_ERROR("Failed to alloc InstanceHolder.");
        RollbackSaveInstances(env, sp);
        return nullptr;
    }
    if (!CallNapiWrap(env, wrapTarget, holder)) {
        LOG_ERROR("Failed to call napi_warp.");
        delete holder;
        RollbackSaveInstances(env, sp);
        return nullptr;
    }
    LOG_INFO("GetOrCreateInstance exit.");
    return sp;
}

bool DataFabricAddressNapi::CallNapiWrap(napi_env env, napi_value wrapTarget, InstanceHolder *holder)
{
    napi_status status = napi_wrap(env, wrapTarget, reinterpret_cast<void *>(holder),
        [](napi_env env, void *data, void *hint) {
            (void)hint;
            LOG_INFO(" enter.");
            InstanceHolder *holder = static_cast<InstanceHolder *>(data);
            {
                std::lock_guard<std::mutex> lock(g_instancesMutex);
                auto it = g_napiInstances.find(env);
                if (it != g_napiInstances.end()) {
                    g_napiInstances.erase(env);
                    LOG_INFO("Remove instance from g_napiInstances.");
                }
            }
            delete holder;
        }, nullptr, nullptr);
    if (status != napi_ok) {
        LOG_ERROR("Failed to call napi_warp.");
        return false;
    }
    return true;
}

std::shared_ptr<DataFabricAddressNapi> DataFabricAddressNapi::TryGetExistingInstance(napi_env env)
{
    LOG_INFO("TryGetExistingInstance enter, g_napiInstances size=%{public}zu", g_napiInstances.size());
    std::lock_guard<std::mutex> lock(g_instancesMutex);
    auto it = g_napiInstances.find(env);
    if (it == g_napiInstances.end()) {
        LOG_INFO("No instance in g_napiInstances.");
        return nullptr;
    }
    LOG_INFO("The g_napiInstances instance use_count=%{public}ld", it->second.use_count());
    return it->second.lock();
}

void DataFabricAddressNapi::RollbackSaveInstances(napi_env env, const std::shared_ptr<DataFabricAddressNapi> &sp)
{
    LOG_INFO("RollbackSaveInstances enter.");
    std::lock_guard<std::mutex> lock(g_instancesMutex);
    auto it = g_napiInstances.find(env);
    if (it == g_napiInstances.end()) {
        LOG_INFO("No instance in g_napiInstances.");
        return;
    }
    auto current = it->second.lock();
    if (current && current.get() == sp.get()) {
        g_napiInstances.erase(it);
        LOG_INFO("Remove instance from g_napiInstances.");
    }
    LOG_INFO("RollbackSaveInstances exit.");
}

int32_t DataFabricAddressNapi::AddCallback(napi_env env, napi_value refHandler,
    const DataFabricAddressParams& inputParams)
{
    LOG_INFO("AddCallback enter.");
    if (inputParams.locationInfo.actionType == ActionType::UPDATE) {
        LOG_INFO("The update action do not need to add callback.");
        return NativePreferences::RUN_OK;
    }

    std::lock_guard<std::mutex> lock(mutex_);
    auto iter = jsCbMap_.find(inputParams);
    if (iter != jsCbMap_.end()) {
        LOG_ERROR("Subscribe callback is already registered.");
        return NativePreferences::SUBSCRIBE_EXCEPTION;
    }
    napi_ref newHandlerRef = nullptr;
    napi_status status = napi_create_reference(env, refHandler, 1, &newHandlerRef);
    if (status != napi_ok || newHandlerRef == nullptr) {
        LOG_ERROR("napi_create_reference failed.");
        return NativePreferences::INTERNAL_EXCEPTION;
    }
    auto listener = std::make_shared<DataFabricAddressListenerNapi>();
    listener->env = env;
    listener->handlerRef = newHandlerRef;
    jsCbMap_.emplace(inputParams, listener);
    LOG_INFO("AddCallback exit.");
    return NativePreferences::RUN_OK;
}

void DataFabricAddressNapi::RollbackCallback(napi_env env, const DataFabricAddressParams& inputParams)
{
    LOG_INFO("RollbackCallback enter.");
    if (inputParams.locationInfo.actionType == ActionType::UPDATE) {
        LOG_INFO("The update action do not need to rollback callback.");
        return;
    }

    std::lock_guard<std::mutex> lock(mutex_);
    auto iter = jsCbMap_.find(inputParams);
    if (iter == jsCbMap_.end()) {
        LOG_INFO("The inputParams not found in the jsCbMap_, do not need to remove.");
        return;
    }
    jsCbMap_.erase(iter);
    LOG_INFO("RollbackCallback exit.");
}

int32_t DataFabricAddressNapi::CheckCallback(napi_env env, napi_value refHandler,
    const DataFabricAddressParams& inputParams)
{
    LOG_INFO("CheckCallback enter.");
    std::lock_guard<std::mutex> lock(mutex_);
    auto iter = jsCbMap_.find(inputParams);
    if (iter == jsCbMap_.end()) {
        LOG_ERROR("The inputParams not found in the jsCbMap_.");
        return NativePreferences::UNSUBSCRIBE_EXCEPTION;
    }
    if (refHandler == nullptr) {
        LOG_INFO("The refHandler is null, skip the callback check.");
        return NativePreferences::RUN_OK;
    }

    napi_value onHandler = nullptr;
    napi_status status = napi_get_reference_value(env, iter->second->handlerRef, &onHandler);
    if (status != napi_ok) {
        LOG_ERROR("napi_get_reference_value failed.");
        return NativePreferences::INTERNAL_EXCEPTION;
    }
    bool isEqual = false;
    status = napi_strict_equals(env, refHandler, onHandler, &isEqual);
    if (status != napi_ok) {
        LOG_ERROR("Failed to call napi_strict_equals.");
        return NativePreferences::INTERNAL_EXCEPTION;
    }
    if (!isEqual) {
        LOG_ERROR("The input callback is not equal with cache callback.");
        return NativePreferences::UNSUBSCRIBE_EXCEPTION;
    }
    LOG_INFO("CheckCallback exit.");
    return NativePreferences::RUN_OK;
}

void DataFabricAddressNapi::RemoveCallback(const DataFabricAddressParams& inputParams)
{
    LOG_INFO("RemoveCallback enter.");
    std::lock_guard<std::mutex> lock(mutex_);
    auto iter = jsCbMap_.find(inputParams);
    if (iter == jsCbMap_.end()) {
        LOG_INFO("The inputParams not found in the jsCbMap_, do not need to remove.");
        return;
    }
    jsCbMap_.erase(iter);
    LOG_INFO("RemoveCallback exit.");
}

void DataFabricAddressNapi::SendToJs(napi_env env, napi_value handler, const DataProcessingResponse& response)
{
    LOG_INFO("SendToJs enter, code=%{public}d", static_cast<int32_t>(response.code));
    if (handler == nullptr) {
        LOG_ERROR("The input handler is null.");
        return;
    }
    napi_value jsValue = nullptr;
    napi_status status = napi_create_object(env, &jsValue);
    if (status != napi_ok) {
        LOG_ERROR("Failed to create object.");
        return;
    }

    SetInt32Value(env, "code", static_cast<int32_t>(response.code), jsValue);
    SetUtf8StringValue(env, "result", response.result, jsValue);

    napi_value callResult = nullptr;
    if (napi_call_function(env, nullptr, handler, 1, &jsValue, &callResult) != napi_ok) {
        LOG_ERROR("Failed to call function.");
        napi_value exception = nullptr;
        if (napi_get_and_clear_last_exception(env, &exception) != napi_ok) {
            LOG_WARN("Failed to get and clear last napi excaption.");
        }
    }
    LOG_INFO("SendToJs exit");
}

bool DataFabricAddressNapi::DispatchToCallback(napi_env env, const DataFabricAddressParams& params,
    const DataProcessingResponse& response)
{
    LOG_INFO("DispatchToCallback enter.");
    napi_value handler = nullptr;
    {
        std::lock_guard<std::mutex> lock(mutex_);
        auto iter = jsCbMap_.find(params);
        if (iter == jsCbMap_.end()) {
            LOG_ERROR("Dispatch to callback failed, no callback found.");
            return false;
        }
        if (napi_get_reference_value(env, iter->second->handlerRef, &handler) != napi_ok || handler == nullptr) {
            LOG_ERROR("Get napi reference value failed.");
            return false;
        }
    }
    SendToJs(env, handler, response);
    LOG_INFO("DispatchToCallback exit.");
    return true;
}

void DataFabricAddressNapi::SetInt32Value(napi_env env, const std::string &fieldStr,
    int32_t intValue, napi_value &result)
{
    napi_handle_scope scope = nullptr;
    napi_status status = napi_open_handle_scope(env, &scope);
    if (status != napi_ok || scope == nullptr) {
        LOG_ERROR("Failed to open scope, error: %{public}d", status);
        return;
    }
    napi_value value = nullptr;
    status = napi_create_int32(env, intValue, &value);
    if (status != napi_ok) {
        LOG_ERROR("Failed to create int32 value for field: %{public}s, error: %{public}d",
            fieldStr.c_str(), status);
        napi_close_handle_scope(env, scope);
        return;
    }
    if (napi_set_named_property(env, result, fieldStr.c_str(), value) != napi_ok) {
        LOG_ERROR("Failed to set named property for field: %{public}s", fieldStr.c_str());
    }
    napi_close_handle_scope(env, scope);
}

void DataFabricAddressNapi::SetUtf8StringValue(napi_env env, const std::string &fieldStr,
    const std::string strValue, napi_value &result)
{
    napi_handle_scope scope = nullptr;
    napi_status status = napi_open_handle_scope(env, &scope);
    if (status != napi_ok || scope == nullptr) {
        LOG_ERROR("Failed to open scope, error: %{public}d", status);
        return;
    }
    napi_value value = nullptr;
    status = napi_create_string_utf8(env, strValue.c_str(), NAPI_AUTO_LENGTH, &value);
    if (status != napi_ok) {
        LOG_ERROR("Failed to create UTF-8 string for field: %{public}s, error: %{public}d", fieldStr.c_str(), status);
        napi_close_handle_scope(env, scope);
        return;
    }
    if (napi_set_named_property(env, result, fieldStr.c_str(), value) != napi_ok) {
        LOG_ERROR("Failed to set named property for field: %{public}s", fieldStr.c_str());
    }
    napi_close_handle_scope(env, scope);
}

void DataFabricAddressListener::OnDataFabricAddressChanged(const DataProcessingResponse& response)
{
    LOG_INFO("NAPI callback enter, code:%{public}d", static_cast<int32_t>(response.code));
    napi_env env = env_;
    DataFabricAddressParams params = inputParams_;
    auto task = [env, params, response]() {
        LOG_INFO("NAPI asyn task enter.");
        napi_handle_scope scope = nullptr;
        napi_status status = napi_open_handle_scope(env, &scope);
        if (status != napi_ok || scope == nullptr) {
            LOG_ERROR("Failed to open scope, error: %{public}d", status);
            return;
        }
        auto instance = DataFabricAddressNapi::TryGetExistingInstance(env);
        if (instance == nullptr) {
            LOG_ERROR("Get napi instance failed.");
            napi_close_handle_scope(env, scope);
            return;
        }
        instance->DispatchToCallback(env, params, response);
        napi_close_handle_scope(env, scope);
    };
    if (napi_ok != napi_send_event(env, task, napi_eprio_immediate, "DataFabricAddressChanged")) {
        LOG_ERROR("Failed to send napi event.");
        return;
    }
    LOG_INFO("NAPI callback exit");
}
#endif // ARKDATA_DATA_FABRIC_ADDRESS_ENABLE
} // End of namespace NativePreferences
} // End of namespace OHOS

/*
 * Copyright (C) 2021 Huawei Device Co., Ltd.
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

#include "preferences_xml_utils.h"
#include "base64_helper.h"
#include <sys/stat.h>

#include <cerrno>
#include <cstring>
#include <sstream>

#include "libxml/parser.h"
#include <libxml/xmlwriter.h>
#include "log_print.h"
#include "preferences_dfx_adapter.h"
#include "preferences_file_lock.h"
#include "preferences_file_operation.h"
#include "preferences_utils.h"

namespace OHOS {
namespace NativePreferences {
constexpr int TOO_MANY_OPEN_FILES = 24;
constexpr int PRE_ALLOCATE_BUFFER_SIZE = 128;
constexpr int NO_SPACE_LEFT_ON_DEVICE = 28;
constexpr int DISK_QUOTA_EXCEEDED = 122;
constexpr int REQUIRED_KEY_NOT_AVAILABLE = 126;
constexpr int REQUIRED_KEY_REVOKED = 128;

constexpr const char *TAG_PREFERENCES = "preferences";
constexpr const char *TAG_VERSION = "version";
constexpr const char *VERSION_VALUE = "1.0";
constexpr const char *ATTR_KEY = "key";
constexpr const char *ATTR_VALUE = "value";

static bool ParseNodeElement(const xmlNode *node, Element &element);
static bool ParsePrimitiveNodeElement(const xmlNode *node, Element &element);
static bool ParseStringNodeElement(const xmlNode *node, Element &element);
static bool ParseArrayNodeElement(const xmlNode *node, Element &element);

struct ValueVisitor {
    std::string_view typeTag;
    std::string valueStr;
    std::string_view childrenTag;
    std::vector<std::string> arrayValues;

    void operator()(int val)
    {
        typeTag = "int";
        valueStr = std::to_string(val);
    }

    void operator()(bool val)
    {
        typeTag = "bool";
        valueStr = val ? "true" : "false";
    }

    void operator()(int64_t val)
    {
        typeTag = "long";
        valueStr = std::to_string(val);
    }

    void operator()(uint64_t val)
    {
        typeTag = "uint64_t";
        valueStr = std::to_string(val);
    }

    void operator()(float val)
    {
        typeTag = "float";
        valueStr = std::to_string(val);
    }

    void operator()(double val)
    {
        typeTag = "double";
        valueStr = std::to_string(val);
    }

    void operator()(const std::string& val)
    {
        typeTag = "string";
        valueStr = val;
    }

    void operator()(const std::vector<std::string>& val)
    {
        typeTag = "stringArray";
        childrenTag = "string";
        arrayValues.reserve(val.size());
        for (const auto& s : val) {
            arrayValues.push_back(s);
        }
    }

    void operator()(const std::vector<double>& val)
    {
        typeTag = "doubleArray";
        childrenTag = "double";
        arrayValues.reserve(val.size());
        for (const auto& d : val) {
            arrayValues.push_back(std::to_string(d));
        }
    }

    void operator()(const std::vector<bool>& val)
    {
        typeTag = "boolArray";
        childrenTag = "bool";
        arrayValues.reserve(val.size());
        for (const auto& b : val) {
            arrayValues.push_back(b ? "true" : "false");
        }
    }

    void operator()(const std::vector<uint8_t>& val)
    {
        typeTag = "uint8Array";
        valueStr = Base64Helper::Encode(val);
    }

    void operator()(const Object& val)
    {
        typeTag = "object";
        valueStr = val.valueStr;
    }

    void operator()(const BigInt& val)
    {
        typeTag = "BigInt";
        childrenTag = "uint64_t";
        arrayValues.reserve(val.words_.size() + 1);
        for (const auto& word : val.words_) {
            arrayValues.push_back(std::to_string(word));
        }
        arrayValues.push_back(std::to_string(static_cast<uint64_t>(val.sign_)));
    }

    void operator()(const std::vector<int>& val)
    {
        typeTag = "intArray";
        childrenTag = "int";
        arrayValues.clear();
        arrayValues.reserve(val.size());
        for (const auto& i : val) {
            arrayValues.push_back(std::to_string(i));
        }
    }

    void operator()(const std::vector<int64_t>& val)
    {
        typeTag = "int64Array";
        childrenTag = "int64";
        arrayValues.clear();
        arrayValues.reserve(val.size());
        for (const auto& i : val) {
            arrayValues.push_back(std::to_string(i));
        }
    }

    void operator()(const std::monostate&)
    {
        typeTag = "unknown";
        LOG_ERROR("Encountered unknown type in PreferencesValue");
    }
};

class XmlWriterWrapper {
public:
    explicit XmlWriterWrapper(xmlTextWriterPtr writer) : writer_(writer) {}
    ~XmlWriterWrapper()
    {
        if (writer_) {
            xmlFreeTextWriter(writer_);
        }
    }

    xmlTextWriterPtr get() const
    {
        return writer_;
    }
private:
    xmlTextWriterPtr writer_;
};

class XmlBufferWrapper {
public:
    explicit XmlBufferWrapper(xmlBufferPtr buffer) : buffer_(buffer) {}
    ~XmlBufferWrapper()
    {
        if (buffer_) {
            xmlBufferFree(buffer_);
        }
    }

    xmlBufferPtr get() const
    {
        return buffer_;
    }
private:
    xmlBufferPtr buffer_;
};

#define XML_CHECK(expr, msg)                                                                        \
    do {                                                                                            \
        if (!(expr)) {                                                                              \
            const xmlError *xmlErr = xmlGetLastError();                                                 \
            LOG_ERROR("%{public}s. Error: %{public}s", msg, xmlErr ? xmlErr->message : "Unknown");  \
            return false;                                                                           \
        }                                                                                           \
    } while (0)

template<typename T>
std::string GetTypeName()
{
    return "unknown";
}

template<>
std::string GetTypeName<int>()
{
    return "int";
}

template<>
std::string GetTypeName<bool>()
{
    return "bool";
}

template<>
std::string GetTypeName<int64_t>()
{
    return "long";
}

template<>
std::string GetTypeName<uint64_t>()
{
    return "uint64_t";
}

template<>
std::string GetTypeName<float>()
{
    return "float";
}

template<>
std::string GetTypeName<double>()
{
    return "double";
}

template<>
std::string GetTypeName<std::string>()
{
    return "string";
}

template<>
std::string GetTypeName<std::vector<std::string>>()
{
    return "stringArray";
}

template<>
std::string GetTypeName<std::vector<double>>()
{
    return "doubleArray";
}

template<>
std::string GetTypeName<std::vector<bool>>()
{
    return "boolArray";
}

template<>
std::string GetTypeName<std::vector<uint8_t>>()
{
    return "uint8Array";
}

template<>
std::string GetTypeName<Object>()
{
    return "object";
}

template<>
std::string GetTypeName<BigInt>()
{
    return "BigInt";
}

template<>
std::string GetTypeName<std::vector<int>>()
{
    return "intArray";
}

template<>
std::string GetTypeName<std::vector<int64_t>>()
{
    return "int64Array";
}

template<typename T>
static void Convert2PrefValue(const Element &element, T &value)
{
    if constexpr (std::is_same<T, std::string>::value) {
        value = element.value_;
    } else if constexpr (std::is_same<T, bool>::value) {
        value = (element.value_.compare("true") == 0) ? true : false;
    } else if constexpr (std::is_same<T, std::monostate>::value) {
        value = std::monostate();
    } else {
        std::stringstream ss;
        ss << element.value_;
        ss >> value;
    }
}

template<typename T>
static void Convert2PrefValue(const Element &element, std::vector<T> &values)
{
    for (const auto &child : element.children_) {
        T value;
        Convert2PrefValue(child, value);
        values.push_back(value);
    }
}

static void Convert2PrefValue(const Element &element, BigInt &value)
{
    for (const auto &child : element.children_) {
        uint64_t val;
        Convert2PrefValue(child, val);
        value.words_.push_back(val);
    }
    value.sign_ = 0;
    if (!value.words_.empty()) {
        value.sign_ = static_cast<int>(value.words_[value.words_.size() - 1]);
        value.words_.pop_back();
    }
}

template<typename T>
bool GetPrefValue(const Element &element, T &value)
{
    LOG_WARN("unknown element type. the key is %{public}s", Anonymous::ToBeAnonymous(element.key_).c_str());
    return false;
}

static void Convert2PrefValue(const Element &element, std::vector<uint8_t> &value)
{
    if (!Base64Helper::Decode(element.value_, value)) {
        value.clear();
    }
}

static void Convert2PrefValue(const Element &element, Object &value)
{
    value.valueStr = element.value_;
}

template<typename T, typename First, typename... Types>
bool GetPrefValue(const Element &element, T &value)
{
    if (element.tag_ == GetTypeName<First>()) {
        First val;
        Convert2PrefValue(element, val);
        value = val;
        return true;
    }
    return GetPrefValue<T, Types...>(element, value);
}

template<typename... Types>
bool Convert2PrefValue(const Element &element, std::variant<Types...> &value)
{
    return GetPrefValue<decltype(value), Types...>(element, value);
}

void ReadXmlElement(const Element &element, std::unordered_map<std::string, PreferencesValue> &prefConMap)
{
    PreferencesValue value(static_cast<int64_t>(0));
    if (Convert2PrefValue(element, value.value_)) {
        prefConMap.insert({element.key_, value});
    }
}

static bool IsFileExist(const std::string &inputPath)
{
    if (inputPath.length() > PATH_MAX) {
        return false;
    }
    struct stat buffer;
    return (stat(inputPath.c_str(), &buffer) == 0);
}

static void RemoveBackupFile(const std::string &fileName)
{
    std::string backupFileName = PreferencesUtils::MakeFilePath(fileName, PreferencesUtils::STR_BACKUP);
    if (IsFileExist(backupFileName) && std::remove(backupFileName.c_str())) {
        LOG_WARN("failed to delete backup file %{public}d.", errno);
    }
}

static xmlDoc *ReadFile(const std::string &fileName, int &errCode)
{
    xmlDoc *doc = xmlReadFile(fileName.c_str(), "UTF-8", XML_PARSE_NOBLANKS | XML_PARSE_HUGE);
    errCode = errno;
    return doc;
}

static void ReportXmlFileCorrupted(const std::string &fileName, const std::string &bundleName,
    const std::string &operationMsg, int errCode)
{
    ReportParam reportParam = { bundleName, NORMAL_DB, ExtractFileName(fileName),
        E_ERROR, errCode, operationMsg };
    PreferencesDfxManager::Report(reportParam, EVENT_NAME_DB_CORRUPTED);
    ReportParam succreportParam = reportParam;
    succreportParam.errCode = E_OK;
    succreportParam.errnoCode = 0;
    succreportParam.appendix = "restore success";
    PreferencesDfxManager::Report(succreportParam, EVENT_NAME_DB_CORRUPTED);
}

static bool ReportNonCorruptError(
    const std::string &faultType, const std::string &fileName, const std::string &bundleName, int errCode)
{
    if (errCode == REQUIRED_KEY_NOT_AVAILABLE || errCode == REQUIRED_KEY_REVOKED) {
        ReportFaultParam reportParam = { faultType, bundleName, NORMAL_DB, ExtractFileName(fileName),
            E_OPERAT_IS_LOCKED, faultType + " the screen is locked." };
        PreferencesDfxManager::ReportAbnormalOperation(reportParam, ReportedFaultBitMap::USE_WHEN_SCREEN_LOCKED);
        return true;
    }
    if (errCode == NO_SPACE_LEFT_ON_DEVICE || errCode == DISK_QUOTA_EXCEEDED || errCode == TOO_MANY_OPEN_FILES) {
        ReportFaultParam param = { faultType, bundleName, NORMAL_DB, ExtractFileName(fileName),
            E_ERROR, faultType + " " + std::strerror(errCode)};
        PreferencesDfxManager::ReportFault(param);
        return true;
    }
    return false;
}

static bool RenameFromBackupFile(
    const std::string &fileName, const std::string &bundleName, bool &isReportCorrupt, bool &isBakFileExist)
{
    std::string backupFileName = PreferencesUtils::MakeFilePath(fileName, PreferencesUtils::STR_BACKUP);
    if (!IsFileExist(backupFileName)) {
        isBakFileExist = false;
        LOG_DEBUG("the backup file does not exist.");
        return false;
    }
    isBakFileExist = true;
    xmlResetLastError();
    int errCode = 0;
    auto bakDoc = std::shared_ptr<xmlDoc>(ReadFile(backupFileName, errCode),
        [](xmlDoc *bakDoc) { xmlFreeDoc(bakDoc); });
    if (bakDoc == nullptr) {
        const xmlError *xmlErr = xmlGetLastError();
        std::string errMessage = (xmlErr != nullptr) ? xmlErr->message : "null";
        LOG_ERROR("%{public}s restore failed, errno:%{public}d, error:%{public}s.",
            ExtractFileName(fileName).c_str(), errCode, errMessage.c_str());
        std::remove(backupFileName.c_str());
        if (ReportNonCorruptError("read bak failed", fileName, bundleName, errCode)) {
            return false;
        }
        isReportCorrupt = true;
        return false;
    }
    if (std::rename(backupFileName.c_str(), fileName.c_str())) {
        LOG_ERROR("failed to restore backup errno %{public}d.", errno);
        return false;
    }
    isReportCorrupt = false;
    struct stat fileStats;
    if (stat(fileName.c_str(), &fileStats) == -1) {
        LOG_ERROR("failed to stat backup file.");
    }
    std::string appindex = "Restored from the backup. The file size is " + std::to_string(fileStats.st_size) + ".";
    ReportFaultParam reportParam = { "read failed", bundleName, NORMAL_DB, ExtractFileName(fileName),
        E_XML_RESTORED_FROM_BACKUP_FILE, appindex };
    PreferencesDfxManager::ReportAbnormalOperation(reportParam, ReportedFaultBitMap::RESTORE_FROM_BAK);
    LOG_INFO("%{public}s restored", ExtractFileName(fileName).c_str());
    return true;
}

static bool RenameFile(const std::string &fileName, const std::string &fileType)
{
    std::string name = PreferencesUtils::MakeFilePath(fileName, fileType);
    if (std::rename(fileName.c_str(), name.c_str())) {
        LOG_ERROR("failed to rename to %{public}s, err:%{public}d.", fileType.c_str(), errno);
        return false;
    }
    return true;
}

static bool RenameToBackupFile(const std::string &fileName)
{
    return RenameFile(fileName, PreferencesUtils::STR_BACKUP);
}

static bool RenameToBrokenFile(const std::string &fileName)
{
    return RenameFile(fileName, PreferencesUtils::STR_BROKEN);
}

static xmlDoc *XmlReadFile(const std::string &fileName, const std::string &bundleName)
{
    xmlDoc *doc = nullptr;
    bool isReport = false;
    bool isMultiProcessing = false;
    PreferencesFileLock fileLock(fileName);
    fileLock.ReadLock(isMultiProcessing);
    int errCode = 0;
    std::string errMessage;
    if (IsFileExist(fileName)) {
        LOG_INFO("file:%{public}s, m:%{public}d.", ExtractFileName(fileName).c_str(), isMultiProcessing);
        doc = ReadFile(fileName, errCode);
        if (doc != nullptr) {
            return doc;
        }
        const xmlError *xmlErr = xmlGetLastError();
        errMessage = (xmlErr != nullptr) ? xmlErr->message : "null";
        LOG_ERROR("failed to read:%{public}s, errno:%{public}d, error:%{public}s.",
            ExtractFileName(fileName).c_str(), errCode, errMessage.c_str());
        if (ReportNonCorruptError("read failed", fileName, bundleName, errCode)) {
            return nullptr;
        }
        if (!RenameToBrokenFile(fileName)) {
            return doc;
        }
        isReport = true;
    }

    bool isExist = true;
    if (RenameFromBackupFile(fileName, bundleName, isReport, isExist)) {
        int bakErrCode = 0;
        doc = ReadFile(fileName, bakErrCode);
        const xmlError *xmlErr = xmlGetLastError();
        std::string message = (xmlErr != nullptr) ? xmlErr->message : "null";
        errMessage.append(" bak: errno is " + std::to_string(bakErrCode) + ", errMessage is " + message);
    }
    if (isMultiProcessing) {
        ReportFaultParam param = { "read failed", bundleName, NORMAL_DB, ExtractFileName(fileName),
            E_OPERAT_IS_CROSS_PROESS, "Cross-process operations." };
        PreferencesDfxManager::ReportFault(param);
        return doc;
    }
    if (isReport) {
        ReportFaultParam param = { "read failed", bundleName, NORMAL_DB, ExtractFileName(fileName),
            E_ERROR, "read failed, " + errMessage};
        isExist ? ReportXmlFileCorrupted(fileName, bundleName, errMessage, errCode) :
            PreferencesDfxManager::ReportFault(param);
    }
    return doc;
}

/* static */
bool PreferencesXmlUtils::ReadSettingXml(const std::string &fileName, const std::string &bundleName,
    std::unordered_map<std::string, PreferencesValue> &conMap)
{
    if (fileName.size() == 0) {
        LOG_ERROR("The length of the file name is 0.");
        return false;
    }
    auto doc =
        std::shared_ptr<xmlDoc>(XmlReadFile(fileName, bundleName), [](xmlDoc *doc) { xmlFreeDoc(doc); });
    if (doc == nullptr) {
        return false;
    }

    xmlNode *root = xmlDocGetRootElement(doc.get());
    if (!root || xmlStrcmp(root->name, reinterpret_cast<const xmlChar *>("preferences"))) {
        LOG_ERROR("Failed to obtain the XML root element.");
        return false;
    }

    bool success = true;
    const xmlNode *cur = nullptr;
    for (cur = root->children; cur != nullptr; cur = cur->next) {
        Element element;

        if (ParseNodeElement(cur, element)) {
            ReadXmlElement(element, conMap);
        } else {
            success = false;
            LOG_ERROR("The error occurred during getting xml child elements.");
            break;
        }
    }
    return success;
}

/* static */
bool ParseNodeElement(const xmlNode *node, Element &element)
{
    if (!xmlStrcmp(node->name, reinterpret_cast<const xmlChar *>("string"))
        || !xmlStrcmp(node->name, reinterpret_cast<const xmlChar *>("uint8Array"))
        || !xmlStrcmp(node->name, reinterpret_cast<const xmlChar *>("object"))) {
        return ParseStringNodeElement(node, element);
    }

    if (!xmlStrcmp(node->name, reinterpret_cast<const xmlChar *>("int"))
        || !xmlStrcmp(node->name, reinterpret_cast<const xmlChar *>("int64"))
        || !xmlStrcmp(node->name, reinterpret_cast<const xmlChar *>("long"))
        || !xmlStrcmp(node->name, reinterpret_cast<const xmlChar *>("bool"))
        || !xmlStrcmp(node->name, reinterpret_cast<const xmlChar *>("float"))
        || !xmlStrcmp(node->name, reinterpret_cast<const xmlChar *>("double"))
        || !xmlStrcmp(node->name, reinterpret_cast<const xmlChar *>("uint64_t"))) {
        return ParsePrimitiveNodeElement(node, element);
    }

    if (!xmlStrcmp(node->name, reinterpret_cast<const xmlChar *>("boolArray"))
        || !xmlStrcmp(node->name, reinterpret_cast<const xmlChar *>("stringArray"))
        || !xmlStrcmp(node->name, reinterpret_cast<const xmlChar *>("doubleArray"))
        || !xmlStrcmp(node->name, reinterpret_cast<const xmlChar *>("intArray"))
        || !xmlStrcmp(node->name, reinterpret_cast<const xmlChar *>("int64Array"))
        || !xmlStrcmp(node->name, reinterpret_cast<const xmlChar *>("BigInt"))
        || !xmlStrcmp(node->name, reinterpret_cast<const xmlChar *>("set"))) {
        return ParseArrayNodeElement(node, element);
    }

    std::string keyName;
    xmlChar *key = xmlGetProp(node, (const xmlChar *)ATTR_KEY);
    if (key != nullptr) {
        keyName = std::string(reinterpret_cast<char *>(key));
        xmlFree(key);
    }
    LOG_ERROR("An unsupported element type was encountered in parsing = %{public}s, keyName = %{public}s.", node->name,
        Anonymous::ToBeAnonymous(keyName).c_str());
    return false;
}

/* static */
bool ParsePrimitiveNodeElement(const xmlNode *node, Element &element)
{
    xmlChar *key = xmlGetProp(node, reinterpret_cast<const xmlChar *>(ATTR_KEY));
    xmlChar *value = xmlGetProp(node, reinterpret_cast<const xmlChar *>(ATTR_VALUE));

    bool success = false;
    if (value != nullptr) { // LCOV_EXCL_BR_LINE
        element.tag_ = std::string(reinterpret_cast<const char *>(node->name));
        if (key != nullptr) {
            element.key_ = std::string(reinterpret_cast<char *>(key));
        }
        element.value_ = std::string(reinterpret_cast<char *>(value));
        success = true;
    } else {
        LOG_ERROR("Failed to obtain a valid key or value when parsing %{public}s.", node->name);
    }

    if (key != nullptr) {
        xmlFree(key);
    }
    if (value != nullptr) { // LCOV_EXCL_BR_LINE
        xmlFree(value);
    }
    return success;
}

/* static */
bool ParseStringNodeElement(const xmlNode *node, Element &element)
{
    xmlChar *key = xmlGetProp(node, (const xmlChar *)ATTR_KEY);
    xmlChar *text = xmlNodeGetContent(node);

    bool success = false;
    if (text != nullptr) { // LCOV_EXCL_BR_LINE
        element.tag_ = std::string(reinterpret_cast<const char *>(node->name));
        if (key != nullptr) {
            element.key_ = std::string(reinterpret_cast<char *>(key));
        }
        element.value_ = std::string(reinterpret_cast<char *>(text));
        success = true;
    } else {
        LOG_ERROR("Failed to obtain a valid key or value when parsing string element.");
    }

    if (key != nullptr) {
        xmlFree(key);
    }
    if (text != nullptr) { // LCOV_EXCL_BR_LINE
        xmlFree(text);
    }
    return success;
}

/* static */
bool ParseArrayNodeElement(const xmlNode *node, Element &element)
{
    xmlChar *key = xmlGetProp(node, (const xmlChar *)ATTR_KEY);
    const xmlNode *children = node->children;

    bool success = false;
    if (key != nullptr) {
        element.tag_ = std::string(reinterpret_cast<const char *>(node->name));
        element.key_ = std::string(reinterpret_cast<char *>(key));

        const xmlNode *cur = nullptr;
        bool finishTravelChild = true;
        for (cur = children; cur != nullptr; cur = cur->next) {
            Element child;
            if (ParseNodeElement(cur, child)) {
                element.children_.push_back(child);
            } else {
                finishTravelChild = false;
                LOG_ERROR("Failed to parse the Array element and could not be completed successfully.");
                break;
            }
        }
        success = finishTravelChild;
    } else {
        LOG_ERROR("Failed to obtain a valid key or value when parsing a Array element.");
    }

    if (key != nullptr) {
        xmlFree(key);
    }
    return success;
}

static void ReportSaveFileFault(const std::string fileName, const std::string &bundleName,
    bool &isReport, bool isMultiProcessing)
{
    int errCode = errno;
    bool isExist = false;
    const xmlError *xmlErr = xmlGetLastError();
    std::string errMessage = (xmlErr != nullptr) ? xmlErr->message : "null";
    LOG_ERROR("Save:%{public}s, errno:%{public}d, error:%{public}s.",
        ExtractFileName(fileName).c_str(), errCode, errMessage.c_str());
    if (IsFileExist(fileName)) {
        RenameToBrokenFile(fileName);
        isReport = true;
    }
    RenameFromBackupFile(fileName, bundleName, isReport, isExist);
    if (ReportNonCorruptError("write failed", fileName, bundleName, errCode)) {
        return;
    }
    if (isMultiProcessing) {
        ReportFaultParam param = { "write failed", bundleName, NORMAL_DB, ExtractFileName(fileName),
            E_OPERAT_IS_CROSS_PROESS, "Cross-process operations." };
        PreferencesDfxManager::ReportFault(param);
        return;
    }
    if (isReport) {
        ReportFaultParam param = { "write failed", bundleName, NORMAL_DB, ExtractFileName(fileName),
            E_ERROR, "write failed, " + errMessage};
        isExist ? ReportXmlFileCorrupted(fileName, bundleName, errMessage, errCode) :
            PreferencesDfxManager::ReportFault(param);
    }
}

static bool SaveXmlFile(const std::string &fileName, const std::string &bundleName, xmlBufferPtr buf)
{
    bool isReport = false;
    bool isMultiProcessing = false;
    PreferencesFileLock fileLock(fileName);
    fileLock.WriteLock(isMultiProcessing);
    LOG_INFO("file:%{public}s, m:%{public}d.", ExtractFileName(fileName).c_str(), isMultiProcessing);
    if (IsFileExist(fileName) && !RenameToBackupFile(fileName)) {
        return false;
    }
    int fd = Open(fileName.c_str());
    if (fd == -1) {
        LOG_ERROR("failed open:%{public}s", ExtractFileName(fileName).c_str());
        ReportSaveFileFault(fileName, bundleName, isReport, isMultiProcessing);
        return false;
    }
    if (Write(fd, buf->content, buf->use) < 0) {
        LOG_ERROR("Failed write:%{public}s", ExtractFileName(fileName).c_str());
        ReportSaveFileFault(fileName, bundleName, isReport, isMultiProcessing);
        Close(fd);
        return false;
    }
    if (!Fsync(fd)) {
        LOG_WARN("Failed to write to the disk.");
    }
    Close(fd);
    RemoveBackupFile(fileName);
    return true;
}

static bool WriteXmlElement(xmlTextWriterPtr writer, const std::string &key, const PreferencesValue &value)
{
    ValueVisitor visitor;
    std::visit(visitor, value.value_);
    const char* tag = visitor.typeTag.data();
    const char* keyPtr = key.c_str();
    if (visitor.typeTag == "string" || visitor.typeTag == "uint8Array" || visitor.typeTag == "object") {
        XML_CHECK(xmlTextWriterStartElement(writer, BAD_CAST tag) >= 0, "Start element failed");
        XML_CHECK(xmlTextWriterWriteAttribute(writer, BAD_CAST ATTR_KEY, BAD_CAST keyPtr) >= 0, "Write attr failed");
        XML_CHECK(xmlTextWriterWriteString(writer, BAD_CAST visitor.valueStr.c_str()) >= 0, "Write value failed");
        XML_CHECK(xmlTextWriterEndElement(writer) >= 0, "End element failed");
    } else if (visitor.typeTag == "int" || visitor.typeTag == "long" ||visitor.typeTag == "float" ||
        visitor.typeTag == "bool" || visitor.typeTag == "double") {
        XML_CHECK(xmlTextWriterStartElement(writer, BAD_CAST tag) >= 0, "Start element failed");
        XML_CHECK(xmlTextWriterWriteAttribute(writer, BAD_CAST ATTR_KEY, BAD_CAST keyPtr) >= 0, "Write attr failed");
        XML_CHECK(xmlTextWriterWriteAttribute(writer, BAD_CAST ATTR_VALUE, BAD_CAST visitor.valueStr.c_str()) >= 0,
            "Write attr failed");
        XML_CHECK(xmlTextWriterEndElement(writer) >= 0, "End element failed");
    } else if (visitor.typeTag == "intArray" || visitor.typeTag == "int64Array" ||
        visitor.typeTag == "doubleArray" || visitor.typeTag == "stringArray" ||
        visitor.typeTag == "boolArray" || visitor.typeTag == "BigInt") {
        XML_CHECK(xmlTextWriterStartElement(writer, BAD_CAST tag) >= 0, "Start element failed");
        XML_CHECK(xmlTextWriterWriteAttribute(writer, BAD_CAST ATTR_KEY, BAD_CAST keyPtr) >= 0, "Write attr failed");
        for (auto &child : visitor.arrayValues) {
            if (visitor.childrenTag == "string") {
                XML_CHECK(xmlTextWriterStartElement(writer, BAD_CAST visitor.childrenTag.data()) >= 0,
                    "Start element failed");
                XML_CHECK(xmlTextWriterWriteString(writer, BAD_CAST child.c_str()) >= 0, "Write value failed");
                XML_CHECK(xmlTextWriterEndElement(writer) >= 0, "End element failed");
            } else {
                XML_CHECK(xmlTextWriterStartElement(writer, BAD_CAST visitor.childrenTag.data()) >= 0,
                    "Start element failed");
                XML_CHECK(xmlTextWriterWriteAttribute(writer, BAD_CAST ATTR_VALUE, BAD_CAST child.c_str()) >= 0,
                    "Write attr failed");
                XML_CHECK(xmlTextWriterEndElement(writer) >= 0, "End element failed");
            }
        }
        XML_CHECK(xmlTextWriterEndElement(writer) >= 0, "End element failed");
    }
    return true;
}

/* static */
bool PreferencesXmlUtils::WriteSettingXml(const std::string &fileName, const std::string &bundleName,
    const std::unordered_map<std::string, PreferencesValue> &writeToDiskMap)
{
    if (fileName.empty()) {
        LOG_ERROR("The length of the file name is 0.");
        return false;
    }

    XmlBufferWrapper bufferWrapper(xmlBufferCreateSize(writeToDiskMap.size() * PRE_ALLOCATE_BUFFER_SIZE));
    if (!bufferWrapper.get()) {
        LOG_ERROR("Failed to create XML buffer");
        return false;
    }
    XmlWriterWrapper writerWrapper(xmlNewTextWriterMemory(bufferWrapper.get(), 0));
    if (!writerWrapper.get()) {
        LOG_ERROR("Failed to create XML writer");
        return false;
    }

    xmlTextWriterPtr writer = writerWrapper.get();
    xmlTextWriterSetIndent(writer, 0);

    XML_CHECK(xmlTextWriterStartDocument(writer, nullptr, "UTF-8", nullptr) >= 0, "Start document failed");
    XML_CHECK(xmlTextWriterStartElement(writer, BAD_CAST TAG_PREFERENCES) >= 0, "Start root element failed");
    XML_CHECK(xmlTextWriterWriteAttribute(writer, BAD_CAST TAG_VERSION, BAD_CAST VERSION_VALUE) >= 0,
            "Write version failed");

    for (const auto& [key, prefValue] : writeToDiskMap) {
        if (!WriteXmlElement(writer, key, prefValue)) {
            return false;
        }
    }

    XML_CHECK(xmlTextWriterEndElement(writer) >= 0, "End root failed");
    XML_CHECK(xmlTextWriterEndDocument(writer) >= 0, "End document failed");

    return SaveXmlFile(fileName, bundleName, bufferWrapper.get());
}
} // End of namespace NativePreferences
} // End of namespace OHOS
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

#include "napi_storage.h"

#include <cerrno>
#include <cmath>
#include <limits>

#include "js_common_utils.h"
#include "napi_async_call.h"
#include "preferences.h"
#include "preferences_errno.h"
#include "preferences_value.h"

using namespace OHOS::NativePreferences;
using namespace OHOS::PreferencesJsKit;

namespace OHOS {
namespace StorageJsKit {
#define MAX_KEY_LENGTH Preferences::MAX_KEY_LENGTH
#define MAX_VALUE_LENGTH Preferences::MAX_VALUE_LENGTH

struct StorageAysncContext : public BaseContext {
    std::string key;
    PreferencesValue defValue = PreferencesValue(static_cast<int>(0));
    std::unordered_map<std::string, PreferencesValue> allElements;
    bool hasKey;
    std::list<std::string> keysModified;
    std::vector<std::weak_ptr<PreferencesObserver>> preferencesObservers;

    StorageAysncContext() : hasKey(false)
    {
    }
    virtual ~StorageAysncContext(){};
};

static __thread napi_ref constructor_;

StorageProxy::StorageProxy(std::shared_ptr<OHOS::NativePreferences::Preferences> &value)
    : value_(value), env_(nullptr), uvQueue_(nullptr)
{
}

StorageProxy::~StorageProxy()
{
    for (auto &observer : dataObserver_) {
        if (observer != nullptr) {
            value_->UnRegisterObserver(observer);
        }
    }
    dataObserver_.clear();
}

void StorageProxy::Destructor(napi_env env, void *nativeObject, void *finalize_hint)
{
    StorageProxy *obj = static_cast<StorageProxy *>(nativeObject);
    delete obj;
}

void StorageProxy::Init(napi_env env, napi_value exports)
{
    napi_property_descriptor descriptors[] = {
        DECLARE_NAPI_FUNCTION("putSync", SetValueSync),
        DECLARE_NAPI_FUNCTION("put", SetValue),
        DECLARE_NAPI_FUNCTION("getSync", GetValueSync),
        DECLARE_NAPI_FUNCTION("get", GetValue),
        DECLARE_NAPI_FUNCTION("deleteSync", DeleteSync),
        DECLARE_NAPI_FUNCTION("delete", Delete),
        DECLARE_NAPI_FUNCTION("clearSync", ClearSync),
        DECLARE_NAPI_FUNCTION("clear", Clear),
        DECLARE_NAPI_FUNCTION("hasSync", HasKeySync),
        DECLARE_NAPI_FUNCTION("has", HasKey),
        DECLARE_NAPI_FUNCTION("flushSync", FlushSync),
        DECLARE_NAPI_FUNCTION("flush", Flush),
        DECLARE_NAPI_FUNCTION("on", RegisterObserver),
        DECLARE_NAPI_FUNCTION("off", UnRegisterObserver),
    };
    napi_value cons = nullptr;
    napi_define_class(env, "Storage", NAPI_AUTO_LENGTH, New, nullptr,
        sizeof(descriptors) / sizeof(napi_property_descriptor), descriptors, &cons);

    napi_create_reference(env, cons, 1, &constructor_);
}

napi_status StorageProxy::NewInstance(napi_env env, napi_value arg, napi_value *instance)
{
    napi_status status;

    const int argc = 1;
    napi_value argv[argc] = { arg };

    napi_value cons;
    status = napi_get_reference_value(env, constructor_, &cons);
    if (status != napi_ok) {
        return status;
    }

    status = napi_new_instance(env, cons, argc, argv, instance);
    if (status != napi_ok) {
        return status;
    }

    return napi_ok;
}

napi_value StorageProxy::New(napi_env env, napi_callback_info info)
{
    size_t argc = 1;
    napi_value args[1] = { 0 };
    napi_value thiz = nullptr;
    NAPI_CALL(env, napi_get_cb_info(env, info, &argc, args, &thiz, nullptr));
    if (thiz == nullptr) {
        LOG_WARN("get this failed");
        return nullptr;
    }

    napi_valuetype valueType = napi_undefined;
    NAPI_CALL(env, napi_typeof(env, args[0], &valueType));
    NAPI_ASSERT(env, valueType == napi_string, "input type not string");
    char *path = new (std::nothrow) char[PATH_MAX];
    if (path == nullptr) {
        LOG_ERROR("StorageProxy::New new failed, path is nullptr");
        return nullptr;
    }
    size_t pathLen = 0;