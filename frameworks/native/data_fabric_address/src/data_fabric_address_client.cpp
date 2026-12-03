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

#include "data_fabric_address_client.h"

#include <utility>
#include <vector>

#include "data_fabric_address_callback.h"
#include "data_fabric_address_errors.h"
#include "data_fabric_address_proxy.h"
#include "ikvstore_data_service.h"
#include "iservice_registry.h"
#include "log_print.h"
#include "system_ability_definition.h"

#undef LOG_TAG
#define LOG_TAG "DataFabricAddressClient"

namespace OHOS {
namespace NativePreferences {

constexpr int32_t LOAD_SA_TIMEOUT_MS = 2000;

DataFabricAddressClient& DataFabricAddressClient::GetInstance()
{
    return DelayedRefSingleton<DataFabricAddressClient>::GetInstance();
}

DataFabricAddressClient::DataFabricAddressClient()
{
}

DataFabricAddressClient::~DataFabricAddressClient()
{
    if (proxy_ != nullptr) {
        auto remoteObject = proxy_->AsObject();
        if (remoteObject != nullptr) {
            remoteObject->RemoveDeathRecipient(deathRecipient_);
        }
    }
}

bool DataFabricAddressClient::Connect()
{
    return Connect(true);
}

bool DataFabricAddressClient::Connect(bool allowLoad)
{
    LOG_INFO("Client connect enter.");
    std::lock_guard<std::mutex> lock(mutex_);
    if (proxy_ != nullptr) {
        auto remoteObject = proxy_->AsObject();
        if (connectState_.load() == ConnectState::CONNECTED && remoteObject != nullptr &&
            !remoteObject->IsObjectDead()) {
            LOG_INFO("proxy has been created.");
            return true;
        }
        LOG_WARN("The cached proxy is not usable, reconnect it.");
        if (remoteObject != nullptr && deathRecipient_ != nullptr) {
            remoteObject->RemoveDeathRecipient(deathRecipient_);
        }
        proxy_ = nullptr;
        deathRecipient_ = nullptr;
        connectState_.store(ConnectState::DISCONNECTED);
    }

    bool connectResult = ConnectProxy(allowLoad);
    connectState_.store(connectResult ? ConnectState::CONNECTED : ConnectState::DISCONNECTED);
    LOG_INFO("Connect exit.");
    return connectResult;
}

bool DataFabricAddressClient::ConnectProxy()
{
    return ConnectProxy(true);
}

bool DataFabricAddressClient::ConnectProxy(bool allowLoad)
{
    sptr<IRemoteObject> remote = GetServiceRemote(allowLoad);
    if (remote == nullptr) {
        return false;
    }
    if (!CreateProxy(remote)) {
        return false;
    }
    LOG_INFO("ConnectProxy exit.");
    return true;
}

sptr<IRemoteObject> DataFabricAddressClient::GetServiceRemote(bool allowLoad)
{
    auto sam = SystemAbilityManagerClient::GetInstance().GetSystemAbilityManager();
    if (sam == nullptr) {
        LOG_ERROR("GetSystemAbilityManager failed");
        return nullptr;
    }

    sptr<IRemoteObject> remote = sam->CheckSystemAbility(DISTRIBUTED_KV_DATA_SERVICE_ABILITY_ID);
    if (remote != nullptr && !remote->IsObjectDead()) {
        return remote;
    }
    if (!allowLoad) {
        // Wait for the automatic restart instead of starting the service.
        LOG_WARN("Check system ability failed and the reload is not allowed.");
        return nullptr;
    }
    LOG_WARN("Check system ability failed, the result is null or dead, preparing to reload.");
    remote = sam->LoadSystemAbility(DISTRIBUTED_KV_DATA_SERVICE_ABILITY_ID, LOAD_SA_TIMEOUT_MS);
    if (remote == nullptr || remote->IsObjectDead()) {
        LOG_ERROR("Reload system ability failed.");
        return nullptr;
    }
    return remote;
}

bool DataFabricAddressClient::CreateProxy(const sptr<IRemoteObject>& remote)
{
    sptr<DistributedKv::IKvStoreDataService> ability = iface_cast<DistributedKv::IKvStoreDataService>(remote);
    if (ability == nullptr) {
        LOG_ERROR("Create service ability failed.");
        return false;
    }

    auto service = ability->GetFeatureInterface("data_fabric_address");
    if (service == nullptr) {
        LOG_ERROR("Get data fabric address service object failed.");
        return false;
    }

    auto *proxy = new (std::nothrow) DataFabricAddressProxy(service);
    if (proxy == nullptr) {
        LOG_ERROR("Get data fabric address service proxy failed.");
        return false;
    }
    proxy_ = proxy;
    auto remoteObject = proxy_->AsObject();
    if (remoteObject == nullptr) {
        LOG_ERROR("Get data fabric address remote object failed.");
        proxy_ = nullptr;
        return false;
    }

    deathRecipient_ = sptr<IRemoteObject::DeathRecipient>(new ServiceDeathRecipient());
    if (deathRecipient_ == nullptr) {
        LOG_ERROR("Create service death recipient failed.");
        proxy_ = nullptr;
        return false;
    }
    if (!remoteObject->AddDeathRecipient(deathRecipient_)) {
        LOG_ERROR("Add death recipient failed.");
        proxy_ = nullptr;
        return false;
    }
    return true;
}

bool DataFabricAddressClient::IsSameSubscriptionIgnoringCoords(const DataFabricAddressParams& candidate,
    const DataFabricAddressParams& storedSubscription) const
{
    if (candidate.scenarioType != storedSubscription.scenarioType) {
        return false;
    }
    if (candidate.locationInfo.points.size() != storedSubscription.locationInfo.points.size()) {
        return false;
    }
    for (size_t i = 0; i < candidate.locationInfo.points.size(); ++i) {
        if (candidate.locationInfo.points[i].labelType != storedSubscription.locationInfo.points[i].labelType) {
            return false;
        }
        if (candidate.locationInfo.points[i].coordinateSystemType !=
            storedSubscription.locationInfo.points[i].coordinateSystemType) {
            return false;
        }
        // Intentionally ignore the coordinate value (lat/lng), it changes on update.
    }
    return true;
}

bool DataFabricAddressClient::HasActiveSubscription(const DataFabricAddressParams& inputParams) const
{
    for (const auto& kv : clientCbMap_) {
        if (kv.first.locationInfo.actionType == ActionType::SUBSCRIPTION &&
            IsSameSubscriptionIgnoringCoords(inputParams, kv.first)) {
            return true;
        }
    }
    return false;
}

int32_t DataFabricAddressClient::Subscribe(const DataFabricAddressParams& inputParams,
    std::shared_ptr<IDataFabricAddressListener> listener)
{
    LOG_INFO("Client subscribe enter.");
    const ActionType actionType = inputParams.locationInfo.actionType;
    {
        std::lock_guard<std::mutex> lock(callbackMutex_);
        if (actionType == ActionType::UPDATE && !HasActiveSubscription(inputParams)) {
            LOG_ERROR("The update action requires an existing subscription of the input params.");
            return ABNORMAL_OPERATION_EXCEPTION;
        }
    }
    if (!Connect()) {
        LOG_ERROR("Client subscribe failed, because connect service error.");
        return INTERNAL_EXCEPTION;
    }
    auto callback = sptr<DataFabricAddressCallback>(new DataFabricAddressCallback(listener));
    sptr<DataFabricAddressCallback> previousCallback { nullptr };
    if (actionType == ActionType::SUBSCRIPTION) {
        std::lock_guard<std::mutex> lock(callbackMutex_);
        auto iter = clientCbMap_.find(inputParams);
        if (iter != clientCbMap_.end()) {
            previousCallback = iter->second;
        }
        clientCbMap_.insert_or_assign(inputParams, callback);
    }
    sptr<IDataFabricAddressService> proxy { nullptr };
    {
        std::lock_guard<std::mutex> lock(mutex_);
        proxy = proxy_;
    }
    LOG_INFO("Before proxy subscribe.");
    int32_t ret = INTERNAL_EXCEPTION;
    if (proxy != nullptr) {
        ret = proxy->Subscribe(inputParams, callback);
    }
    if (ret != RUN_OK && actionType == ActionType::SUBSCRIPTION) {
        LOG_ERROR("Proxy subscribe failed, result=%{public}d", ret);
        std::lock_guard<std::mutex> lock(callbackMutex_);
        auto iter = clientCbMap_.find(inputParams);
        if (iter != clientCbMap_.end() && iter->second.GetRefPtr() == callback.GetRefPtr()) {
            if (previousCallback != nullptr) {
                iter->second = previousCallback;
            } else {
                clientCbMap_.erase(iter);
            }
        }
    }
    LOG_INFO("Client subscribe exit.");
    return ret;
}

int32_t DataFabricAddressClient::Unsubscribe(const DataFabricAddressParams& inputParams)
{
    LOG_INFO("Client Unsubscribe enter.");
    sptr<DataFabricAddressCallback> localCallback { nullptr };
    {
        // Cancel locally first so an in-flight resubscription cannot revive it.
        std::lock_guard<std::mutex> lock(callbackMutex_);
        auto iter = clientCbMap_.find(inputParams);
        if (iter != clientCbMap_.end()) {
            localCallback = iter->second;
            clientCbMap_.erase(iter);
        }
    }
    // A missing service means the cancel is already complete locally.
    bool connected = Connect(false);
    sptr<IDataFabricAddressService> proxy { nullptr };
    {
        std::lock_guard<std::mutex> lock(mutex_);
        proxy = proxy_;
    }
    int32_t ret = INTERNAL_EXCEPTION;
    if (connected && proxy != nullptr) {
        ret = proxy->Unsubscribe(inputParams);
    }
    if (ret == RUN_OK) {
        LOG_INFO("Client unsubscribe exit.");
        return RUN_OK;
    }
    if (ret == INTERNAL_EXCEPTION) {
        // The local cancellation already took effect, the error reports the incomplete service teardown.
        LOG_WARN("The service is unavailable, the unsubscribe is cancelled locally.");
        return ret;
    }
    // Keep the subscription on a caller error, restore it unless a newer one exists.
    if (localCallback != nullptr) {
        std::lock_guard<std::mutex> lock(callbackMutex_);
        clientCbMap_.emplace(inputParams, localCallback);
    }
    LOG_INFO("Client unsubscribe exit with error:%{public}d.", ret);
    return ret;
}

void DataFabricAddressClient::ResetProxy(const wptr<IRemoteObject>& remote)
{
    LOG_INFO("Client ResetProxy enter.");
    {
        std::lock_guard<std::mutex> lock(mutex_);
        if (remote == nullptr || proxy_ == nullptr) {
            LOG_WARN("ResetProxy input remote is null or the proxy_ is null.");
            return;
        }
        auto remoteObject = proxy_->AsObject();
        if (remoteObject == nullptr || remoteObject != remote.promote()) {
            LOG_WARN("ResetProxy the remoteObject is null or the remoteObject not equal to the input remote.");
            return;
        }
        remoteObject->RemoveDeathRecipient(deathRecipient_);
        proxy_ = nullptr;
        deathRecipient_ = nullptr;
        connectState_.store(ConnectState::DISCONNECTED);
        LOG_INFO("subscription info exists on the client, start subscribe SA status.");
        sptr<ISystemAbilityManager> sam = SystemAbilityManagerClient::GetInstance().GetSystemAbilityManager();
        if (sam == nullptr) {
            LOG_ERROR("Get system ability manager failed.");
            return;
        }
        if (SAStatusCallback_ != nullptr) {
            sam->UnSubscribeSystemAbility(DISTRIBUTED_KV_DATA_SERVICE_ABILITY_ID, SAStatusCallback_);
            SAStatusCallback_ = nullptr;
        }
        SAStatusCallback_ = new SAStatusChange();
        sam->SubscribeSystemAbility(DISTRIBUTED_KV_DATA_SERVICE_ABILITY_ID, SAStatusCallback_);
    }
    LOG_INFO("Client ResetProxy exit.");
}

void DataFabricAddressClient::ServiceDeathRecipient::OnRemoteDied(const wptr<IRemoteObject>& remote)
{
    LOG_INFO("Client OnRemoteDied enter.");
    DataFabricAddressClient::GetInstance().ResetProxy(remote);
}

void DataFabricAddressClient::SAStatusChange::OnAddSystemAbility(int32_t systemAbilityId,
    const std::string& deviceId)
{
    LOG_INFO("SA: %{public}d loaded.", systemAbilityId);
    if (systemAbilityId != DISTRIBUTED_KV_DATA_SERVICE_ABILITY_ID) {
        return;
    }
    auto &client = DataFabricAddressClient::GetInstance();
    sptr<ISystemAbilityManager> sam = SystemAbilityManagerClient::GetInstance().GetSystemAbilityManager();
    if (sam == nullptr) {
        LOG_ERROR("OnAddSystemAbility sam is null.");
        return;
    }
    {
        std::lock_guard<std::mutex> lock(client.mutex_);
        if (client.SAStatusCallback_ == nullptr) {
            LOG_ERROR("OnAddSystemAbility SAStatusCallback_ is null.");
            return;
        }
        sam->UnSubscribeSystemAbility(DISTRIBUTED_KV_DATA_SERVICE_ABILITY_ID, client.SAStatusCallback_);
        client.SAStatusCallback_ = nullptr;
    }
    client.ResubscribeAll();
    LOG_INFO("Client OnAddSystemAbility exit.");
}

void DataFabricAddressClient::SAStatusChange::OnRemoveSystemAbility(int32_t systemAbilityId,
    const std::string& deviceId)
{
    LOG_INFO("SA: %{public}d removed.", systemAbilityId);
}

void DataFabricAddressClient::ResubscribeAll()
{
    std::vector<std::pair<DataFabricAddressParams, sptr<DataFabricAddressCallback>>> subscriptions;
    {
        std::lock_guard<std::mutex> lock(callbackMutex_);
        for (const auto &entry : clientCbMap_) {
            subscriptions.emplace_back(entry.first, entry.second);
        }
    }
    if (subscriptions.empty()) {
        return;
    }
    if (!Connect(false)) {
        LOG_WARN("The service is not available for the resubscription.");
        return;
    }
    sptr<IDataFabricAddressService> proxy { nullptr };
    {
        std::lock_guard<std::mutex> lock(mutex_);
        proxy = proxy_;
    }
    if (proxy == nullptr) {
        return;
    }
    for (const auto &entry : subscriptions) {
        int32_t ret = proxy->Subscribe(entry.first, entry.second);
        if (ret == RUN_OK) {
            CleanupResubscribedSubscription(entry.first);
            continue;
        }
        LOG_ERROR("Resubscribe the cached subscription failed, result=%{public}d", ret);
    }
}

void DataFabricAddressClient::CleanupResubscribedSubscription(const DataFabricAddressParams& params)
{
    {
        std::lock_guard<std::mutex> lock(callbackMutex_);
        if (clientCbMap_.find(params) != clientCbMap_.end()) {
            return;
        }
    }
    sptr<IDataFabricAddressService> proxy { nullptr };
    {
        std::lock_guard<std::mutex> lock(mutex_);
        proxy = proxy_;
    }
    if (proxy == nullptr) {
        return;
    }
    LOG_INFO("The subscription was cancelled during the resubscription, unsubscribe it again.");
    int32_t ret = proxy->Unsubscribe(params);
    if (ret != RUN_OK) {
        LOG_WARN("Cleanup unsubscribe failed, result=%{public}d", ret);
    }
    // Restore a newer subscription created during the cleanup.
    sptr<DataFabricAddressCallback> current { nullptr };
    {
        std::lock_guard<std::mutex> lock(callbackMutex_);
        auto iter = clientCbMap_.find(params);
        if (iter != clientCbMap_.end()) {
            current = iter->second;
        }
    }
    if (current != nullptr) {
        int32_t resubscribeRet = proxy->Subscribe(params, current);
        if (resubscribeRet != RUN_OK) {
            LOG_WARN("Restore the new subscription failed, result=%{public}d", resubscribeRet);
        }
    }
}

void DataFabricAddressCallback::OnDataFabricAddressChanged(const DataProcessingResponse& response)
{
    LOG_INFO("Client OnDataFabricAddressChanged code:%{public}d", static_cast<int32_t>(response.code));
    if (dataFabricAddressListener_ == nullptr) {
        LOG_ERROR("OnDataFabricAddressChanged dataFabricAddressListener_is null.");
        return;
    }
    dataFabricAddressListener_->OnDataFabricAddressChanged(response);
    LOG_INFO("Client OnDataFabricAddressChanged exit.");
}
} // End of namespace NativePreferences
} // End of namespace OHOS
