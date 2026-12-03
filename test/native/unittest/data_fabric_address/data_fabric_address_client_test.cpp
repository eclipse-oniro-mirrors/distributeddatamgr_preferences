/*
 * Copyright (c) 2026 Huawei Device Co., Ltd.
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

#include "system_ability_definition.h"
#include "data_fabric_address_client.h"
#include "data_fabric_address_errors.h"
#include "data_fabric_address_mock.h"
#include "system_ability_manager_mock.h"

#include <gmock/gmock.h>
#include <gtest/gtest.h>

#include <memory>
#include <new>
#include <string>
#include <vector>

using namespace testing::ext;
using namespace OHOS;
using namespace OHOS::NativePreferences;

namespace {
bool g_failProxyAllocation = false;
}

// The proxy allocation uses new (std::nothrow). Replace the global nothrow allocation function so a
// unit test can force the allocation failure branch deterministically.
void *operator new(std::size_t size, const std::nothrow_t &) noexcept
{
    if (g_failProxyAllocation && size == sizeof(OHOS::NativePreferences::DataFabricAddressProxy)) {
        return nullptr;
    }
    return ::operator new(size);
}

void operator delete(void *ptr, const std::nothrow_t &) noexcept
{
    ::operator delete(ptr);
}

namespace {
using ::testing::_;
using ::testing::An;
using ::testing::NiceMock;
using ::testing::Return;

sptr<DistributedKv::MockIKvStoreDataService> g_mockKvService;

sptr<IRemoteBroker> MockKvStoreDataServiceCreator(const sptr<IRemoteObject>& object)
{
    (void)object;
    return g_mockKvService;
}

struct KvStoreDataServiceRegistrar {
    KvStoreDataServiceRegistrar()
    {
        static BrokerDelegatorBase delegator;
        BrokerRegistration::Get().Register(DistributedKv::MockIKvStoreDataService::GetDescriptor(),
            MockKvStoreDataServiceCreator, &delegator);
    }
};
static KvStoreDataServiceRegistrar g_kvStoreDataServiceRegistrar;

class DataFabricAddressClientTest : public testing::Test {
public:
    static void SetUpTestCase(void);
    static void TearDownTestCase(void);
    void SetUp() override;
    void TearDown() override;

    void ExpectSuccessConnect(const sptr<MockRemoteObject>& remote);
    static DataFabricAddressParams CreateParams(const BusinessScenario scenario, const ActionType action,
        const std::vector<LocationInfo>& points);

    std::shared_ptr<NiceMock<SystemAbilityMock>> sam_;
    sptr<NiceMock<SystemAbilityManagerMock>> samgr_;
    sptr<MockRemoteObject> featureRemote_;
    std::shared_ptr<MockDataFabricAddressListener> listener_;
};

void DataFabricAddressClientTest::SetUpTestCase(void)
{
}

void DataFabricAddressClientTest::TearDownTestCase(void)
{
}

void DataFabricAddressClientTest::SetUp(void)
{
    sam_ = std::make_shared<NiceMock<SystemAbilityMock>>();
    ISystemAbilityBase::sab = sam_;
    samgr_ = new NiceMock<SystemAbilityManagerMock>();
    featureRemote_ = new MockRemoteObject();
    featureRemote_->isProxy_ = true;
    featureRemote_->sendRequestResult_ = 0;
    featureRemote_->replyResult_ = RUN_OK;
    listener_ = std::make_shared<MockDataFabricAddressListener>();
    ON_CALL(*sam_, GetSystemAbilityManager()).WillByDefault(Return(samgr_));
    ON_CALL(*samgr_, CheckSystemAbility(_)).WillByDefault(Return(sptr<IRemoteObject>()));
    ON_CALL(*samgr_, LoadSystemAbility(_, An<int32_t>())).WillByDefault(Return(sptr<IRemoteObject>()));
    ON_CALL(*samgr_, SubscribeSystemAbility(_, _)).WillByDefault(Return(0));
    ON_CALL(*samgr_, UnSubscribeSystemAbility(_, _)).WillByDefault(Return(0));
    g_mockKvService = new DistributedKv::MockIKvStoreDataService(new MockRemoteObject());
    g_mockKvService->SetFeatureRemote(featureRemote_);
}

void DataFabricAddressClientTest::TearDown(void)
{
    DataFabricAddressClient& client = DataFabricAddressClient::GetInstance();
    client.proxy_ = nullptr;
    client.SAStatusCallback_ = nullptr;
    client.deathRecipient_ = nullptr;
    client.clientCbMap_.clear();
    client.connectState_.store(DataFabricAddressClient::ConnectState::DISCONNECTED);
    ISystemAbilityBase::sab = nullptr;
    sam_ = nullptr;
    samgr_ = nullptr;
    featureRemote_ = nullptr;
    listener_ = nullptr;
    g_mockKvService = nullptr;
}

void DataFabricAddressClientTest::ExpectSuccessConnect(const sptr<MockRemoteObject>& remote)
{
    remote->isProxy_ = true;
    remote->isDead_ = false;
    remote->addDeathRecipientResult_ = true;
    ON_CALL(*samgr_, CheckSystemAbility(DISTRIBUTED_KV_DATA_SERVICE_ABILITY_ID)).WillByDefault(Return(remote));
}

DataFabricAddressParams DataFabricAddressClientTest::CreateParams(const BusinessScenario scenario,
    const ActionType action, const std::vector<LocationInfo>& points)
{
    DataFabricAddressParams params;
    params.scenarioType = scenario;
    params.locationInfo.actionType = action;
    params.locationInfo.points = points;
    return params;
}

static LocationInfo CreateLocationInfo(LabelType label, CoordinateSystemType coord, double latitude, double longitude)
{
    LocationInfo locationInfo;
    locationInfo.labelType = label;
    locationInfo.coordinateSystemType = coord;
    locationInfo.locationPoint.latitude = latitude;
    locationInfo.locationPoint.longitude = longitude;
    return locationInfo;
}

/**
 * @tc.name: NativeDataFabricAddressClientTest_001
 * @tc.desc: testcase of DataFabricAddressClient::Subscribe when Connect succeeds and proxy subscribe succeeds
 * @tc.type: FUNC
 */
HWTEST_F(DataFabricAddressClientTest, NativeDataFabricAddressClientTest_001, TestSize.Level0)
{
    sptr<MockRemoteObject> remote = new MockRemoteObject();
    ExpectSuccessConnect(remote);
    const DataFabricAddressParams params = CreateParams(BusinessScenario::SCENARIO_NAVIGATION_COMMUTE,
        ActionType::SUBSCRIPTION, { CreateLocationInfo(LabelType::HOME, CoordinateSystemType::WGS84, 39.9, 116.4) });
    int32_t ret = DataFabricAddressClient::GetInstance().Subscribe(params, listener_);

    DataFabricAddressClient& client = DataFabricAddressClient::GetInstance();
    EXPECT_EQ(ret, RUN_OK);
    EXPECT_TRUE(client.proxy_ != nullptr);
    EXPECT_EQ(client.clientCbMap_.size(), 1u);
    EXPECT_TRUE(featureRemote_->deathRecipient_ != nullptr);
    EXPECT_EQ(client.deathRecipient_, featureRemote_->deathRecipient_);
    EXPECT_FALSE(remote->removedDeathRecipient_);
    EXPECT_EQ(featureRemote_->requestCode_,
        static_cast<uint32_t>(IDataFabricAddressService::RemoteOperation::SUBSCRIBE));
    EXPECT_TRUE(featureRemote_->remoteObject_ != nullptr);
}

/**
 * @tc.name: NativeDataFabricAddressClientTest_002
 * @tc.desc: testcase of DataFabricAddressClient::Subscribe when proxy is already created
 * @tc.type: FUNC
 */
HWTEST_F(DataFabricAddressClientTest, NativeDataFabricAddressClientTest_002, TestSize.Level0)
{
    sptr<MockRemoteObject> remote = new MockRemoteObject();
    ExpectSuccessConnect(remote);
    const DataFabricAddressParams first = CreateParams(BusinessScenario::SCENARIO_NAVIGATION_COMMUTE,
        ActionType::SUBSCRIPTION, { CreateLocationInfo(LabelType::HOME, CoordinateSystemType::WGS84, 1.0, 2.0) });
    ASSERT_EQ(DataFabricAddressClient::GetInstance().Subscribe(first, listener_), RUN_OK);

    auto& client = DataFabricAddressClient::GetInstance();
    ASSERT_TRUE(client.proxy_ != nullptr);
    const DataFabricAddressParams second = CreateParams(BusinessScenario::SCENARIO_NAVIGATION_COMMUTE,
        ActionType::UPDATE, { CreateLocationInfo(LabelType::HOME, CoordinateSystemType::WGS84, 1.0, 2.0) });
    EXPECT_EQ(client.Subscribe(second, listener_), RUN_OK);
    EXPECT_EQ(client.clientCbMap_.size(), 1u);
}

/**
 * @tc.name: NativeDataFabricAddressClientTest_003
 * @tc.desc: testcase of Connect after reload when CheckSystemAbility returns a dead object
 * @tc.type: FUNC
 */
HWTEST_F(DataFabricAddressClientTest, NativeDataFabricAddressClientTest_003, TestSize.Level0)
{
    sptr<MockRemoteObject> deadRemote = new MockRemoteObject();
    deadRemote->isProxy_ = true;
    deadRemote->isDead_ = true;
    sptr<MockRemoteObject> aliveRemote = new MockRemoteObject();
    aliveRemote->isProxy_ = true;
    aliveRemote->isDead_ = false;
    ON_CALL(*samgr_, CheckSystemAbility(DISTRIBUTED_KV_DATA_SERVICE_ABILITY_ID)).WillByDefault(Return(deadRemote));
    ON_CALL(*samgr_, LoadSystemAbility(DISTRIBUTED_KV_DATA_SERVICE_ABILITY_ID, An<int32_t>()))
        .WillByDefault(Return(aliveRemote));

    const DataFabricAddressParams params = CreateParams(BusinessScenario::SCENARIO_NAVIGATION_COMMUTE,
        ActionType::SUBSCRIPTION, { CreateLocationInfo(LabelType::HOME, CoordinateSystemType::WGS84, 1.0, 2.0) });
    int32_t ret = DataFabricAddressClient::GetInstance().Subscribe(params, listener_);

    EXPECT_EQ(ret, RUN_OK);
    auto& client = DataFabricAddressClient::GetInstance();
    EXPECT_TRUE(client.proxy_ != nullptr);
    EXPECT_TRUE(featureRemote_->deathRecipient_ != nullptr);
    EXPECT_EQ(client.deathRecipient_, featureRemote_->deathRecipient_);
}

/**
 * @tc.name: NativeDataFabricAddressClientTest_004
 * @tc.desc: testcase of Connect when CheckSystemAbility and reload both fail
 * @tc.type: FUNC
 */
HWTEST_F(DataFabricAddressClientTest, NativeDataFabricAddressClientTest_004, TestSize.Level0)
{
    ON_CALL(*samgr_, CheckSystemAbility(DISTRIBUTED_KV_DATA_SERVICE_ABILITY_ID))
        .WillByDefault(Return(sptr<IRemoteObject>()));
    ON_CALL(*samgr_, LoadSystemAbility(DISTRIBUTED_KV_DATA_SERVICE_ABILITY_ID, An<int32_t>()))
        .WillByDefault(Return(sptr<IRemoteObject>()));

    const DataFabricAddressParams params = CreateParams(BusinessScenario::SCENARIO_NAVIGATION_COMMUTE,
        ActionType::SUBSCRIPTION, { CreateLocationInfo(LabelType::HOME, CoordinateSystemType::WGS84, 1.0, 2.0) });
    int32_t ret = DataFabricAddressClient::GetInstance().Subscribe(params, listener_);

    EXPECT_EQ(ret, INTERNAL_EXCEPTION);
    EXPECT_TRUE(DataFabricAddressClient::GetInstance().proxy_ == nullptr);
}

/**
 * @tc.name: NativeDataFabricAddressClientTest_005
 * @tc.desc: testcase of Connect when reload returns a dead object
 * @tc.type: FUNC
 */
HWTEST_F(DataFabricAddressClientTest, NativeDataFabricAddressClientTest_005, TestSize.Level0)
{
    sptr<MockRemoteObject> exceptRemote = new MockRemoteObject();
    exceptRemote->isProxy_ = true;
    exceptRemote->isDead_ = true;
    sptr<MockRemoteObject> reloadDeadRemote = new MockRemoteObject();
    reloadDeadRemote->isProxy_ = true;
    reloadDeadRemote->isDead_ = true;
    ON_CALL(*samgr_, CheckSystemAbility(DISTRIBUTED_KV_DATA_SERVICE_ABILITY_ID))
        .WillByDefault(Return(exceptRemote));
    ON_CALL(*samgr_, LoadSystemAbility(DISTRIBUTED_KV_DATA_SERVICE_ABILITY_ID, An<int32_t>()))
        .WillByDefault(Return(reloadDeadRemote));

    const DataFabricAddressParams params = CreateParams(BusinessScenario::SCENARIO_NAVIGATION_COMMUTE,
        ActionType::SUBSCRIPTION, { CreateLocationInfo(LabelType::HOME, CoordinateSystemType::WGS84, 1.0, 2.0) });
    int32_t ret = DataFabricAddressClient::GetInstance().Subscribe(params, listener_);

    EXPECT_EQ(ret, INTERNAL_EXCEPTION);
    EXPECT_TRUE(DataFabricAddressClient::GetInstance().proxy_ == nullptr);
}

/**
 * @tc.name: NativeDataFabricAddressClientTest_006
 * @tc.desc: testcase of Connect when iface_cast returns null (remote is not a proxy and descriptor mismatched)
 * @tc.type: FUNC
 */
HWTEST_F(DataFabricAddressClientTest, NativeDataFabricAddressClientTest_006, TestSize.Level0)
{
    sptr<MockRemoteObject> remote = new MockRemoteObject();
    remote->isProxy_ = false;
    remote->isDead_ = false;
    ON_CALL(*samgr_, CheckSystemAbility(DISTRIBUTED_KV_DATA_SERVICE_ABILITY_ID)).WillByDefault(Return(remote));

    const DataFabricAddressParams params = CreateParams(BusinessScenario::SCENARIO_NAVIGATION_COMMUTE,
        ActionType::SUBSCRIPTION, { CreateLocationInfo(LabelType::HOME, CoordinateSystemType::WGS84, 1.0, 2.0) });
    int32_t ret = DataFabricAddressClient::GetInstance().Subscribe(params, listener_);

    EXPECT_EQ(ret, INTERNAL_EXCEPTION);
    EXPECT_TRUE(DataFabricAddressClient::GetInstance().proxy_ == nullptr);
}

/**
 * @tc.name: NativeDataFabricAddressClientTest_007
 * @tc.desc: testcase of Connect when GetSystemAbilityManager returns null
 * @tc.type: FUNC
 */
HWTEST_F(DataFabricAddressClientTest, NativeDataFabricAddressClientTest_007, TestSize.Level0)
{
    ON_CALL(*sam_, GetSystemAbilityManager()).WillByDefault(Return(sptr<ISystemAbilityManager>()));

    const DataFabricAddressParams params = CreateParams(BusinessScenario::SCENARIO_NAVIGATION_COMMUTE,
        ActionType::SUBSCRIPTION, { CreateLocationInfo(LabelType::HOME, CoordinateSystemType::WGS84, 1.0, 2.0) });
    int32_t ret = DataFabricAddressClient::GetInstance().Subscribe(params, listener_);

    EXPECT_EQ(ret, INTERNAL_EXCEPTION);
    EXPECT_TRUE(DataFabricAddressClient::GetInstance().proxy_ == nullptr);
}

/**
 * @tc.name: NativeDataFabricAddressClientTest_008
 * @tc.desc: testcase of Connect when GetFeatureInterface returns null
 * @tc.type: FUNC
 */
HWTEST_F(DataFabricAddressClientTest, NativeDataFabricAddressClientTest_008, TestSize.Level0)
{
    sptr<MockRemoteObject> remote = new MockRemoteObject();
    ExpectSuccessConnect(remote);
    g_mockKvService->SetFeatureRemote(nullptr);

    const DataFabricAddressParams params = CreateParams(BusinessScenario::SCENARIO_NAVIGATION_COMMUTE,
        ActionType::SUBSCRIPTION, { CreateLocationInfo(LabelType::HOME, CoordinateSystemType::WGS84, 1.0, 2.0) });
    int32_t ret = DataFabricAddressClient::GetInstance().Subscribe(params, listener_);

    EXPECT_EQ(ret, INTERNAL_EXCEPTION);
    EXPECT_TRUE(DataFabricAddressClient::GetInstance().proxy_ == nullptr);
}

/**
 * @tc.name: NativeDataFabricAddressClientTest_009
 * @tc.desc: testcase of Connect when AddDeathRecipient fails
 * @tc.type: FUNC
 */
HWTEST_F(DataFabricAddressClientTest, NativeDataFabricAddressClientTest_009, TestSize.Level0)
{
    sptr<MockRemoteObject> remote = new MockRemoteObject();
    remote->isProxy_ = true;
    remote->isDead_ = false;
    featureRemote_->addDeathRecipientResult_ = false;
    ON_CALL(*samgr_, CheckSystemAbility(DISTRIBUTED_KV_DATA_SERVICE_ABILITY_ID)).WillByDefault(Return(remote));

    const DataFabricAddressParams params = CreateParams(BusinessScenario::SCENARIO_NAVIGATION_COMMUTE,
        ActionType::SUBSCRIPTION, { CreateLocationInfo(LabelType::HOME, CoordinateSystemType::WGS84, 1.0, 2.0) });
    int32_t ret = DataFabricAddressClient::GetInstance().Subscribe(params, listener_);

    EXPECT_EQ(ret, INTERNAL_EXCEPTION);
    EXPECT_TRUE(DataFabricAddressClient::GetInstance().proxy_ == nullptr);
}

/**
 * @tc.name: NativeDataFabricAddressClientTest_010
 * @tc.desc: testcase of DataFabricAddressClient::Unsubscribe success
 * @tc.type: FUNC
 */
HWTEST_F(DataFabricAddressClientTest, NativeDataFabricAddressClientTest_010, TestSize.Level0)
{
    sptr<MockRemoteObject> remote = new MockRemoteObject();
    ExpectSuccessConnect(remote);
    const DataFabricAddressParams params = CreateParams(BusinessScenario::SCENARIO_NAVIGATION_COMMUTE,
        ActionType::SUBSCRIPTION, { CreateLocationInfo(LabelType::HOME, CoordinateSystemType::WGS84, 1.0, 2.0) });
    auto& client = DataFabricAddressClient::GetInstance();
    ASSERT_EQ(client.Subscribe(params, listener_), RUN_OK);
    ASSERT_EQ(client.clientCbMap_.size(), 1u);

    int32_t ret = client.Unsubscribe(params);

    EXPECT_EQ(ret, RUN_OK);
    EXPECT_EQ(client.clientCbMap_.size(), 0u);
    EXPECT_EQ(featureRemote_->requestCode_,
        static_cast<uint32_t>(IDataFabricAddressService::RemoteOperation::UNSUBSCRIBE));
}

/**
 * @tc.name: NativeDataFabricAddressClientTest_011
 * @tc.desc: testcase of DataFabricAddressClient::Unsubscribe when the params is not subscribed
 * @tc.type: FUNC
 */
HWTEST_F(DataFabricAddressClientTest, NativeDataFabricAddressClientTest_011, TestSize.Level0)
{
    sptr<MockRemoteObject> remote = new MockRemoteObject();
    ExpectSuccessConnect(remote);
    const DataFabricAddressParams subscribed = CreateParams(BusinessScenario::SCENARIO_NAVIGATION_COMMUTE,
        ActionType::SUBSCRIPTION, { CreateLocationInfo(LabelType::HOME, CoordinateSystemType::WGS84, 1.0, 2.0) });
    auto& client = DataFabricAddressClient::GetInstance();
    ASSERT_EQ(client.Subscribe(subscribed, listener_), RUN_OK);
    ASSERT_EQ(client.clientCbMap_.size(), 1u);

    const DataFabricAddressParams notSubscribed = CreateParams(BusinessScenario::SCENARIO_NAVIGATION_COMMUTE,
        ActionType::UPDATE, {});
    int32_t ret = client.Unsubscribe(notSubscribed);

    EXPECT_EQ(ret, RUN_OK);
    EXPECT_EQ(client.clientCbMap_.size(), 1u);
}

/**
 * @tc.name: NativeDataFabricAddressClientTest_012
 * @tc.desc: testcase of DataFabricAddressClient::Unsubscribe returns an internal error and cancels the
 *           subscription locally
 * @tc.type: FUNC
 * @tc.author: agent
 */
HWTEST_F(DataFabricAddressClientTest, NativeDataFabricAddressClientTest_012, TestSize.Level0)
{
    sptr<MockRemoteObject> remote = new MockRemoteObject();
    ExpectSuccessConnect(remote);
    const DataFabricAddressParams params = CreateParams(BusinessScenario::SCENARIO_NAVIGATION_COMMUTE,
        ActionType::SUBSCRIPTION, { CreateLocationInfo(LabelType::HOME, CoordinateSystemType::WGS84, 1.0, 2.0) });
    auto& client = DataFabricAddressClient::GetInstance();
    ASSERT_EQ(client.Subscribe(params, listener_), RUN_OK);
    ASSERT_EQ(client.clientCbMap_.size(), 1u);

    featureRemote_->sendRequestResult_ = -1;
    int32_t ret = client.Unsubscribe(params);

    EXPECT_EQ(ret, INTERNAL_EXCEPTION);
    EXPECT_EQ(client.clientCbMap_.size(), 0u);
}

/**
 * @tc.name: NativeDataFabricAddressClientTest_013
 * @tc.desc: testcase of DataFabricAddressClient::Subscribe when proxy subscribe fails
 * @tc.type: FUNC
 */
HWTEST_F(DataFabricAddressClientTest, NativeDataFabricAddressClientTest_013, TestSize.Level0)
{
    sptr<MockRemoteObject> remote = new MockRemoteObject();
    ExpectSuccessConnect(remote);
    featureRemote_->sendRequestResult_ = -1;

    const DataFabricAddressParams params = CreateParams(BusinessScenario::SCENARIO_NAVIGATION_COMMUTE,
        ActionType::SUBSCRIPTION, { CreateLocationInfo(LabelType::HOME, CoordinateSystemType::WGS84, 1.0, 2.0) });
    int32_t ret = DataFabricAddressClient::GetInstance().Subscribe(params, listener_);

    EXPECT_EQ(ret, INTERNAL_EXCEPTION);
    EXPECT_EQ(DataFabricAddressClient::GetInstance().clientCbMap_.size(), 0u);
}

/**
 * @tc.name: NativeDataFabricAddressClientTest_014
 * @tc.desc: testcase of ResetProxy when the input remote is null
 * @tc.type: FUNC
 */
HWTEST_F(DataFabricAddressClientTest, NativeDataFabricAddressClientTest_014, TestSize.Level0)
{
    sptr<MockRemoteObject> remote = new MockRemoteObject();
    ExpectSuccessConnect(remote);
    const DataFabricAddressParams params = CreateParams(BusinessScenario::SCENARIO_NAVIGATION_COMMUTE,
        ActionType::SUBSCRIPTION, { CreateLocationInfo(LabelType::HOME, CoordinateSystemType::WGS84, 1.0, 2.0) });
    auto& client = DataFabricAddressClient::GetInstance();
    ASSERT_EQ(client.Subscribe(params, listener_), RUN_OK);
    ASSERT_TRUE(client.proxy_ != nullptr);

    wptr<IRemoteObject> nullRemote;
    client.ResetProxy(nullRemote);

    EXPECT_TRUE(client.proxy_ != nullptr);
    EXPECT_FALSE(featureRemote_->removedDeathRecipient_);
}

/**
 * @tc.name: NativeDataFabricAddressClientTest_015
 * @tc.desc: testcase of ResetProxy when proxy_ is null
 * @tc.type: FUNC
 */
HWTEST_F(DataFabricAddressClientTest, NativeDataFabricAddressClientTest_015, TestSize.Level0)
{
    auto& client = DataFabricAddressClient::GetInstance();
    ASSERT_TRUE(client.proxy_ == nullptr);

    wptr<IRemoteObject> remote(featureRemote_);
    client.ResetProxy(remote);

    EXPECT_TRUE(client.proxy_ == nullptr);
    EXPECT_FALSE(featureRemote_->removedDeathRecipient_);
}

/**
 * @tc.name: NativeDataFabricAddressClientTest_016
 * @tc.desc: testcase of ResetProxy when the remoteObject not equal to the input remote
 * @tc.type: FUNC
 */
HWTEST_F(DataFabricAddressClientTest, NativeDataFabricAddressClientTest_016, TestSize.Level0)
{
    sptr<MockRemoteObject> remote = new MockRemoteObject();
    ExpectSuccessConnect(remote);
    const DataFabricAddressParams params = CreateParams(BusinessScenario::SCENARIO_NAVIGATION_COMMUTE,
        ActionType::SUBSCRIPTION, { CreateLocationInfo(LabelType::HOME, CoordinateSystemType::WGS84, 1.0, 2.0) });
    auto& client = DataFabricAddressClient::GetInstance();
    ASSERT_EQ(client.Subscribe(params, listener_), RUN_OK);
    ASSERT_TRUE(client.proxy_ != nullptr);

    client.ResetProxy(wptr<IRemoteObject>(remote));

    EXPECT_TRUE(client.proxy_ != nullptr);
    EXPECT_FALSE(featureRemote_->removedDeathRecipient_);
}

/**
 * @tc.name: NativeDataFabricAddressClientTest_017
 * @tc.desc: testcase of ResetProxy success when GetSystemAbilityManager returns null
 * @tc.type: FUNC
 */
HWTEST_F(DataFabricAddressClientTest, NativeDataFabricAddressClientTest_017, TestSize.Level0)
{
    sptr<MockRemoteObject> remote = new MockRemoteObject();
    ExpectSuccessConnect(remote);
    const DataFabricAddressParams params = CreateParams(BusinessScenario::SCENARIO_NAVIGATION_COMMUTE,
        ActionType::SUBSCRIPTION, { CreateLocationInfo(LabelType::HOME, CoordinateSystemType::WGS84, 1.0, 2.0) });
    auto& client = DataFabricAddressClient::GetInstance();
    ASSERT_EQ(client.Subscribe(params, listener_), RUN_OK);
    ASSERT_TRUE(client.proxy_ != nullptr);

    ON_CALL(*sam_, GetSystemAbilityManager()).WillByDefault(Return(sptr<ISystemAbilityManager>()));
    client.ResetProxy(wptr<IRemoteObject>(featureRemote_));

    EXPECT_TRUE(client.proxy_ == nullptr);
    EXPECT_TRUE(featureRemote_->removedDeathRecipient_);
    EXPECT_TRUE(client.SAStatusCallback_ == nullptr);
}

/**
 * @tc.name: NativeDataFabricAddressClientTest_018
 * @tc.desc: testcase of ResetProxy registers the SA status listener, the add notification reconnects
 *           and resubscribes
 * @tc.type: FUNC
 * @tc.author: agent
 */
HWTEST_F(DataFabricAddressClientTest, NativeDataFabricAddressClientTest_018, TestSize.Level0)
{
    sptr<MockRemoteObject> remote = new MockRemoteObject();
    ExpectSuccessConnect(remote);
    const DataFabricAddressParams params = CreateParams(BusinessScenario::SCENARIO_NAVIGATION_COMMUTE,
        ActionType::SUBSCRIPTION, { CreateLocationInfo(LabelType::HOME, CoordinateSystemType::WGS84, 1.0, 2.0) });
    auto& client = DataFabricAddressClient::GetInstance();
    ASSERT_EQ(client.Subscribe(params, listener_), RUN_OK);
    ASSERT_TRUE(client.proxy_ != nullptr);

    ON_CALL(*samgr_, SubscribeSystemAbility(DISTRIBUTED_KV_DATA_SERVICE_ABILITY_ID, _)).WillByDefault(Return(0));
    client.ResetProxy(wptr<IRemoteObject>(featureRemote_));

    EXPECT_TRUE(client.proxy_ == nullptr);
    EXPECT_TRUE(featureRemote_->removedDeathRecipient_);
    ASSERT_TRUE(client.SAStatusCallback_ != nullptr);
    EXPECT_EQ(featureRemote_->subscribeCount_, 1);

    DataFabricAddressClient::SAStatusChange statusChange;
    statusChange.OnAddSystemAbility(DISTRIBUTED_KV_DATA_SERVICE_ABILITY_ID, "");

    EXPECT_TRUE(client.proxy_ != nullptr);
    EXPECT_EQ(featureRemote_->subscribeCount_, 2);
}

/**
 * @tc.name: NativeDataFabricAddressClientTest_019
 * @tc.desc: testcase of ServiceDeathRecipient::OnRemoteDied registers the status listener and the add
 *           notification resubscribes the cached subscription
 * @tc.type: FUNC
 * @tc.author: agent
 */
HWTEST_F(DataFabricAddressClientTest, NativeDataFabricAddressClientTest_019, TestSize.Level0)
{
    sptr<MockRemoteObject> remote = new MockRemoteObject();
    ExpectSuccessConnect(remote);
    const DataFabricAddressParams params = CreateParams(BusinessScenario::SCENARIO_NAVIGATION_COMMUTE,
        ActionType::SUBSCRIPTION, { CreateLocationInfo(LabelType::HOME, CoordinateSystemType::WGS84, 1.0, 2.0) });
    auto& client = DataFabricAddressClient::GetInstance();
    ASSERT_EQ(client.Subscribe(params, listener_), RUN_OK);
    ASSERT_TRUE(client.proxy_ != nullptr);

    DataFabricAddressClient::ServiceDeathRecipient deathRecipient;
    deathRecipient.OnRemoteDied(wptr<IRemoteObject>(featureRemote_));

    EXPECT_TRUE(client.proxy_ == nullptr);
    EXPECT_TRUE(featureRemote_->removedDeathRecipient_);
    ASSERT_TRUE(client.SAStatusCallback_ != nullptr);
    EXPECT_EQ(featureRemote_->subscribeCount_, 1);

    DataFabricAddressClient::SAStatusChange statusChange;
    statusChange.OnAddSystemAbility(DISTRIBUTED_KV_DATA_SERVICE_ABILITY_ID, "");

    EXPECT_TRUE(client.proxy_ != nullptr);
    EXPECT_EQ(featureRemote_->subscribeCount_, 2);
}

/**
 * @tc.name: NativeDataFabricAddressClientTest_020
 * @tc.desc: testcase of SAStatusChange::OnAddSystemAbility when SAStatusCallback_ is null
 * @tc.type: FUNC
 */
HWTEST_F(DataFabricAddressClientTest, NativeDataFabricAddressClientTest_020, TestSize.Level0)
{
    DataFabricAddressClient::SAStatusChange statusChange;
    EXPECT_TRUE(DataFabricAddressClient::GetInstance().SAStatusCallback_ == nullptr);

    statusChange.OnAddSystemAbility(DISTRIBUTED_KV_DATA_SERVICE_ABILITY_ID, "");

    DataFabricAddressClient& client = DataFabricAddressClient::GetInstance();
    EXPECT_TRUE(client.SAStatusCallback_ == nullptr);
    EXPECT_TRUE(client.proxy_ == nullptr);
}

/**
 * @tc.name: NativeDataFabricAddressClientTest_021
 * @tc.desc: testcase of SAStatusChange::OnAddSystemAbility when GetSystemAbilityManager returns null
 * @tc.type: FUNC
 */
HWTEST_F(DataFabricAddressClientTest, NativeDataFabricAddressClientTest_021, TestSize.Level0)
{
    auto& client = DataFabricAddressClient::GetInstance();
    client.SAStatusCallback_ = new DataFabricAddressClient::SAStatusChange();
    ON_CALL(*sam_, GetSystemAbilityManager()).WillByDefault(Return(sptr<ISystemAbilityManager>()));

    DataFabricAddressClient::SAStatusChange statusChange;
    statusChange.OnAddSystemAbility(DISTRIBUTED_KV_DATA_SERVICE_ABILITY_ID, "");
    EXPECT_TRUE(client.SAStatusCallback_ != nullptr);
}

/**
 * @tc.name: NativeDataFabricAddressClientTest_022
 * @tc.desc: testcase of SAStatusChange::OnAddSystemAbility success
 * @tc.type: FUNC
 */
HWTEST_F(DataFabricAddressClientTest, NativeDataFabricAddressClientTest_022, TestSize.Level0)
{
    sptr<MockRemoteObject> remote = new MockRemoteObject();
    ExpectSuccessConnect(remote);
    const DataFabricAddressParams params = CreateParams(BusinessScenario::SCENARIO_NAVIGATION_COMMUTE,
        ActionType::SUBSCRIPTION, { CreateLocationInfo(LabelType::HOME, CoordinateSystemType::WGS84, 1.0, 2.0) });
    auto& client = DataFabricAddressClient::GetInstance();
    ASSERT_EQ(client.Subscribe(params, listener_), RUN_OK);
    ASSERT_TRUE(client.proxy_ != nullptr);

    client.ResetProxy(wptr<IRemoteObject>(featureRemote_));
    EXPECT_TRUE(client.proxy_ == nullptr);
    ASSERT_TRUE(client.SAStatusCallback_ != nullptr);
    EXPECT_EQ(featureRemote_->subscribeCount_, 1);

    ON_CALL(*samgr_, UnSubscribeSystemAbility(DISTRIBUTED_KV_DATA_SERVICE_ABILITY_ID, _)).WillByDefault(Return(0));
    DataFabricAddressClient::SAStatusChange statusChange;
    statusChange.OnAddSystemAbility(DISTRIBUTED_KV_DATA_SERVICE_ABILITY_ID, "");

    EXPECT_TRUE(client.proxy_ != nullptr);
    EXPECT_EQ(featureRemote_->subscribeCount_, 2);
}

/**
 * @tc.name: NativeDataFabricAddressClientTest_023
 * @tc.desc: testcase of SAStatusChange::OnRemoveSystemAbility
 * @tc.type: FUNC
 */
HWTEST_F(DataFabricAddressClientTest, NativeDataFabricAddressClientTest_023, TestSize.Level0)
{
    DataFabricAddressClient::SAStatusChange statusChange;
    statusChange.OnRemoveSystemAbility(DISTRIBUTED_KV_DATA_SERVICE_ABILITY_ID, "");

    auto& client = DataFabricAddressClient::GetInstance();
    EXPECT_TRUE(client.SAStatusCallback_ == nullptr);
    EXPECT_TRUE(client.proxy_ == nullptr);
}

/**
 * @tc.name: NativeDataFabricAddressClientTest_024
 * @tc.desc: testcase of DataFabricAddressClient destructor removes the death recipient
 * @tc.type: FUNC
 */
HWTEST_F(DataFabricAddressClientTest, NativeDataFabricAddressClientTest_024, TestSize.Level0)
{
    sptr<MockRemoteObject> service = new MockRemoteObject();
    service->isProxy_ = true;

    DataFabricAddressClient* client = new DataFabricAddressClient();
    client->proxy_ = new DataFabricAddressProxy(service);
    client->deathRecipient_ = new DataFabricAddressClient::ServiceDeathRecipient();
    delete client;

    EXPECT_TRUE(service->removedDeathRecipient_);
}

/**
 * @tc.name: NativeDataFabricAddressClientTest_025
 * @tc.desc: testcase of DataFabricAddressClient destructor when proxy_ is null
 * @tc.type: FUNC
 */
HWTEST_F(DataFabricAddressClientTest, NativeDataFabricAddressClientTest_025, TestSize.Level0)
{
    DataFabricAddressClient* client = new DataFabricAddressClient();
    ASSERT_TRUE(client != nullptr);
    EXPECT_TRUE(client->proxy_ == nullptr);
    EXPECT_TRUE(client->clientCbMap_.empty());
    delete client;
}

/**
 * @tc.name: NativeDataFabricAddressClientTest_026
 * @tc.desc: testcase of DataFabricAddressClient::Subscribe when the update action has no existing subscription
 * @tc.type: FUNC
 */
HWTEST_F(DataFabricAddressClientTest, NativeDataFabricAddressClientTest_026, TestSize.Level0)
{
    const DataFabricAddressParams params = CreateParams(BusinessScenario::SCENARIO_NAVIGATION_COMMUTE,
        ActionType::UPDATE, { CreateLocationInfo(LabelType::HOME, CoordinateSystemType::WGS84, 1.0, 2.0) });
    int32_t ret = DataFabricAddressClient::GetInstance().Subscribe(params, listener_);

    EXPECT_EQ(ret, ABNORMAL_OPERATION_EXCEPTION);
    EXPECT_TRUE(DataFabricAddressClient::GetInstance().proxy_ == nullptr);
    EXPECT_EQ(DataFabricAddressClient::GetInstance().clientCbMap_.size(), 0u);
    EXPECT_EQ(featureRemote_->requestCode_, 0u);
}

/**
 * @tc.name: NativeDataFabricAddressClientTest_027
 * @tc.desc: testcase of DataFabricAddressClient::Subscribe when the update action has the same
 * active subscription but with different coordinate values
 * @tc.type: FUNC
 */
HWTEST_F(DataFabricAddressClientTest, NativeDataFabricAddressClientTest_027, TestSize.Level0)
{
    sptr<MockRemoteObject> remote = new MockRemoteObject();
    ExpectSuccessConnect(remote);
    auto& client = DataFabricAddressClient::GetInstance();
    const DataFabricAddressParams subscribed = CreateParams(BusinessScenario::SCENARIO_NAVIGATION_COMMUTE,
        ActionType::SUBSCRIPTION, { CreateLocationInfo(LabelType::HOME, CoordinateSystemType::WGS84, 1.0, 2.0) });
    ASSERT_EQ(client.Subscribe(subscribed, listener_), RUN_OK);
    ASSERT_EQ(client.clientCbMap_.size(), 1u);

    const DataFabricAddressParams updated = CreateParams(BusinessScenario::SCENARIO_NAVIGATION_COMMUTE,
        ActionType::UPDATE, { CreateLocationInfo(LabelType::HOME, CoordinateSystemType::WGS84, 9.0, 8.0) });
    int32_t ret = client.Subscribe(updated, listener_);

    EXPECT_EQ(ret, RUN_OK);
    EXPECT_EQ(client.clientCbMap_.size(), 1u);
}

/**
 * @tc.name: NativeDataFabricAddressClientTest_028
 * @tc.desc: testcase of DataFabricAddressClient::Subscribe when the update action does not match
 * any active subscription because the location structure differs
 * @tc.type: FUNC
 */
HWTEST_F(DataFabricAddressClientTest, NativeDataFabricAddressClientTest_028, TestSize.Level0)
{
    sptr<MockRemoteObject> remote = new MockRemoteObject();
    ExpectSuccessConnect(remote);
    auto& client = DataFabricAddressClient::GetInstance();
    const DataFabricAddressParams subscribed = CreateParams(BusinessScenario::SCENARIO_NAVIGATION_COMMUTE,
        ActionType::SUBSCRIPTION, { CreateLocationInfo(LabelType::HOME, CoordinateSystemType::WGS84, 1.0, 2.0) });
    ASSERT_EQ(client.Subscribe(subscribed, listener_), RUN_OK);
    ASSERT_EQ(client.clientCbMap_.size(), 1u);

    const DataFabricAddressParams mismatched = CreateParams(BusinessScenario::SCENARIO_NAVIGATION_COMMUTE,
        ActionType::UPDATE, { CreateLocationInfo(LabelType::COMPANY, CoordinateSystemType::WGS84, 9.0, 8.0) });
    int32_t ret = client.Subscribe(mismatched, listener_);

    EXPECT_EQ(ret, ABNORMAL_OPERATION_EXCEPTION);
    EXPECT_EQ(client.clientCbMap_.size(), 1u);
}

/**
 * @tc.name: NativeDataFabricAddressClientTest_029
 * @tc.desc: testcase of the resubscription after the SA add notification when the service was down
 *           when the death was detected
 * @tc.type: FUNC
 * @tc.author: agent
 */
HWTEST_F(DataFabricAddressClientTest, NativeDataFabricAddressClientTest_029, TestSize.Level0)
{
    sptr<MockRemoteObject> remote = new MockRemoteObject();
    ExpectSuccessConnect(remote);
    const DataFabricAddressParams params = CreateParams(BusinessScenario::SCENARIO_NAVIGATION_COMMUTE,
        ActionType::SUBSCRIPTION, { CreateLocationInfo(LabelType::HOME, CoordinateSystemType::WGS84, 1.0, 2.0) });
    auto& client = DataFabricAddressClient::GetInstance();
    ASSERT_EQ(client.Subscribe(params, listener_), RUN_OK);
    ASSERT_EQ(featureRemote_->subscribeCount_, 1);

    // The service is down, wait for the add notification.
    ON_CALL(*samgr_, CheckSystemAbility(DISTRIBUTED_KV_DATA_SERVICE_ABILITY_ID))
        .WillByDefault(Return(sptr<IRemoteObject>()));
    ON_CALL(*samgr_, LoadSystemAbility(DISTRIBUTED_KV_DATA_SERVICE_ABILITY_ID, An<int32_t>()))
        .WillByDefault(Return(sptr<IRemoteObject>()));
    client.ResetProxy(wptr<IRemoteObject>(featureRemote_));

    EXPECT_TRUE(client.proxy_ == nullptr);
    EXPECT_EQ(featureRemote_->subscribeCount_, 1);

    // The add notification re-subscribes the cached subscription.
    ON_CALL(*samgr_, CheckSystemAbility(DISTRIBUTED_KV_DATA_SERVICE_ABILITY_ID)).WillByDefault(Return(remote));
    featureRemote_->requestCode_ = 0;
    DataFabricAddressClient::SAStatusChange statusChange;
    statusChange.OnAddSystemAbility(DISTRIBUTED_KV_DATA_SERVICE_ABILITY_ID, "");

    EXPECT_TRUE(client.proxy_ != nullptr);
    EXPECT_EQ(featureRemote_->subscribeCount_, 2);
    EXPECT_EQ(featureRemote_->requestCode_,
        static_cast<uint32_t>(IDataFabricAddressService::RemoteOperation::SUBSCRIBE));
    EXPECT_EQ(client.clientCbMap_.size(), 1u);
}

/**
 * @tc.name: NativeDataFabricAddressClientTest_032
 * @tc.desc: testcase of an unsubscribe during the service outage returning the error and not being
 *           resurrected by the recovery
 * @tc.type: FUNC
 * @tc.author: agent
 */
HWTEST_F(DataFabricAddressClientTest, NativeDataFabricAddressClientTest_032, TestSize.Level0)
{
    sptr<MockRemoteObject> remote = new MockRemoteObject();
    ExpectSuccessConnect(remote);
    const DataFabricAddressParams params = CreateParams(BusinessScenario::SCENARIO_NAVIGATION_COMMUTE,
        ActionType::SUBSCRIPTION, { CreateLocationInfo(LabelType::HOME, CoordinateSystemType::WGS84, 1.0, 2.0) });
    auto& client = DataFabricAddressClient::GetInstance();
    ASSERT_EQ(client.Subscribe(params, listener_), RUN_OK);
    ASSERT_EQ(featureRemote_->subscribeCount_, 1);

    ON_CALL(*samgr_, CheckSystemAbility(DISTRIBUTED_KV_DATA_SERVICE_ABILITY_ID))
        .WillByDefault(Return(sptr<IRemoteObject>()));
    ON_CALL(*samgr_, LoadSystemAbility(DISTRIBUTED_KV_DATA_SERVICE_ABILITY_ID, An<int32_t>()))
        .WillByDefault(Return(sptr<IRemoteObject>()));
    client.ResetProxy(wptr<IRemoteObject>(featureRemote_));
    ASSERT_EQ(client.clientCbMap_.size(), 1u);

    // The service is unavailable, the cancel is local and the error is returned.
    EXPECT_EQ(client.Unsubscribe(params), INTERNAL_EXCEPTION);
    EXPECT_EQ(client.clientCbMap_.size(), 0u);

    featureRemote_->requestCode_ = 0;
    ON_CALL(*samgr_, CheckSystemAbility(DISTRIBUTED_KV_DATA_SERVICE_ABILITY_ID)).WillByDefault(Return(remote));
    DataFabricAddressClient::SAStatusChange statusChange;
    statusChange.OnAddSystemAbility(DISTRIBUTED_KV_DATA_SERVICE_ABILITY_ID, "");

    EXPECT_EQ(client.clientCbMap_.size(), 0u);
    EXPECT_EQ(featureRemote_->subscribeCount_, 1);
    EXPECT_EQ(featureRemote_->requestCode_, 0u);
}

/**
 * @tc.name: NativeDataFabricAddressClientTest_033
 * @tc.desc: testcase of an unsubscribe rejected by the service keeping the local subscription
 * @tc.type: FUNC
 * @tc.author: agent
 */
HWTEST_F(DataFabricAddressClientTest, NativeDataFabricAddressClientTest_033, TestSize.Level0)
{
    sptr<MockRemoteObject> remote = new MockRemoteObject();
    ExpectSuccessConnect(remote);
    const DataFabricAddressParams params = CreateParams(BusinessScenario::SCENARIO_NAVIGATION_COMMUTE,
        ActionType::SUBSCRIPTION, { CreateLocationInfo(LabelType::HOME, CoordinateSystemType::WGS84, 1.0, 2.0) });
    auto& client = DataFabricAddressClient::GetInstance();
    ASSERT_EQ(client.Subscribe(params, listener_), RUN_OK);
    featureRemote_->replyResult_ = UNSUBSCRIBE_EXCEPTION;

    int32_t ret = client.Unsubscribe(params);

    EXPECT_EQ(ret, UNSUBSCRIBE_EXCEPTION);
    EXPECT_EQ(client.clientCbMap_.size(), 1u);
}

/**
 * @tc.name: NativeDataFabricAddressClientTest_034
 * @tc.desc: testcase of Connect reconnecting when the cached proxy state is not connected
 * @tc.type: FUNC
 * @tc.author: agent
 */
HWTEST_F(DataFabricAddressClientTest, NativeDataFabricAddressClientTest_034, TestSize.Level0)
{
    sptr<MockRemoteObject> remote = new MockRemoteObject();
    ExpectSuccessConnect(remote);
    const DataFabricAddressParams params = CreateParams(BusinessScenario::SCENARIO_NAVIGATION_COMMUTE,
        ActionType::SUBSCRIPTION, { CreateLocationInfo(LabelType::HOME, CoordinateSystemType::WGS84, 1.0, 2.0) });
    auto& client = DataFabricAddressClient::GetInstance();
    ASSERT_EQ(client.Subscribe(params, listener_), RUN_OK);
    ASSERT_TRUE(client.proxy_ != nullptr);
    ASSERT_TRUE(client.deathRecipient_ != nullptr);

    client.connectState_.store(DataFabricAddressClient::ConnectState::DISCONNECTED);
    EXPECT_TRUE(client.Connect(false));
    EXPECT_TRUE(client.proxy_ != nullptr);
    EXPECT_TRUE(featureRemote_->removedDeathRecipient_);
}

/**
 * @tc.name: NativeDataFabricAddressClientTest_035
 * @tc.desc: testcase of Connect reconnecting when the cached proxy has no death recipient
 * @tc.type: FUNC
 * @tc.author: agent
 */
HWTEST_F(DataFabricAddressClientTest, NativeDataFabricAddressClientTest_035, TestSize.Level0)
{
    sptr<MockRemoteObject> remote = new MockRemoteObject();
    ExpectSuccessConnect(remote);
    const DataFabricAddressParams params = CreateParams(BusinessScenario::SCENARIO_NAVIGATION_COMMUTE,
        ActionType::SUBSCRIPTION, { CreateLocationInfo(LabelType::HOME, CoordinateSystemType::WGS84, 1.0, 2.0) });
    auto& client = DataFabricAddressClient::GetInstance();
    ASSERT_EQ(client.Subscribe(params, listener_), RUN_OK);
    ASSERT_TRUE(client.proxy_ != nullptr);

    client.deathRecipient_ = nullptr;
    client.connectState_.store(DataFabricAddressClient::ConnectState::DISCONNECTED);
    EXPECT_TRUE(client.Connect(false));
    EXPECT_TRUE(client.proxy_ != nullptr);
    EXPECT_FALSE(featureRemote_->removedDeathRecipient_);
}

/**
 * @tc.name: NativeDataFabricAddressClientTest_036
 * @tc.desc: testcase of Connect reconnecting when the cached remote object is dead
 * @tc.type: FUNC
 * @tc.author: agent
 */
HWTEST_F(DataFabricAddressClientTest, NativeDataFabricAddressClientTest_036, TestSize.Level0)
{
    sptr<MockRemoteObject> remote = new MockRemoteObject();
    ExpectSuccessConnect(remote);
    const DataFabricAddressParams params = CreateParams(BusinessScenario::SCENARIO_NAVIGATION_COMMUTE,
        ActionType::SUBSCRIPTION, { CreateLocationInfo(LabelType::HOME, CoordinateSystemType::WGS84, 1.0, 2.0) });
    auto& client = DataFabricAddressClient::GetInstance();
    ASSERT_EQ(client.Subscribe(params, listener_), RUN_OK);
    ASSERT_TRUE(client.proxy_ != nullptr);

    featureRemote_->isDead_ = true;
    client.connectState_.store(DataFabricAddressClient::ConnectState::CONNECTED);
    EXPECT_TRUE(client.Connect(false));
    EXPECT_TRUE(client.proxy_ != nullptr);
    EXPECT_TRUE(featureRemote_->removedDeathRecipient_);
}

/**
 * @tc.name: NativeDataFabricAddressClientTest_037
 * @tc.desc: testcase of the no-argument ConnectProxy overload connecting with load allowed
 * @tc.type: FUNC
 * @tc.author: agent
 */
HWTEST_F(DataFabricAddressClientTest, NativeDataFabricAddressClientTest_037, TestSize.Level0)
{
    sptr<MockRemoteObject> remote = new MockRemoteObject();
    ExpectSuccessConnect(remote);

    EXPECT_TRUE(DataFabricAddressClient::GetInstance().ConnectProxy());
    EXPECT_TRUE(DataFabricAddressClient::GetInstance().proxy_ != nullptr);
}

/**
 * @tc.name: NativeDataFabricAddressClientTest_038
 * @tc.desc: testcase of a repeated subscription replacing the cached callback
 * @tc.type: FUNC
 * @tc.author: agent
 */
HWTEST_F(DataFabricAddressClientTest, NativeDataFabricAddressClientTest_038, TestSize.Level0)
{
    sptr<MockRemoteObject> remote = new MockRemoteObject();
    ExpectSuccessConnect(remote);
    const DataFabricAddressParams params = CreateParams(BusinessScenario::SCENARIO_NAVIGATION_COMMUTE,
        ActionType::SUBSCRIPTION, { CreateLocationInfo(LabelType::HOME, CoordinateSystemType::WGS84, 1.0, 2.0) });
    auto& client = DataFabricAddressClient::GetInstance();
    ASSERT_EQ(client.Subscribe(params, listener_), RUN_OK);
    ASSERT_EQ(client.clientCbMap_.size(), 1u);
    sptr<DataFabricAddressCallback> previous = client.clientCbMap_.begin()->second;

    EXPECT_EQ(client.Subscribe(params, listener_), RUN_OK);
    ASSERT_EQ(client.clientCbMap_.size(), 1u);
    EXPECT_NE(client.clientCbMap_.begin()->second.GetRefPtr(), previous.GetRefPtr());
}

/**
 * @tc.name: NativeDataFabricAddressClientTest_039
 * @tc.desc: testcase of a repeated subscription failure restoring the previous callback
 * @tc.type: FUNC
 * @tc.author: agent
 */
HWTEST_F(DataFabricAddressClientTest, NativeDataFabricAddressClientTest_039, TestSize.Level0)
{
    sptr<MockRemoteObject> remote = new MockRemoteObject();
    ExpectSuccessConnect(remote);
    const DataFabricAddressParams params = CreateParams(BusinessScenario::SCENARIO_NAVIGATION_COMMUTE,
        ActionType::SUBSCRIPTION, { CreateLocationInfo(LabelType::HOME, CoordinateSystemType::WGS84, 1.0, 2.0) });
    auto& client = DataFabricAddressClient::GetInstance();
    ASSERT_EQ(client.Subscribe(params, listener_), RUN_OK);
    sptr<DataFabricAddressCallback> previous = client.clientCbMap_.begin()->second;

    featureRemote_->sendRequestResult_ = -1;
    EXPECT_EQ(client.Subscribe(params, listener_), INTERNAL_EXCEPTION);
    ASSERT_EQ(client.clientCbMap_.size(), 1u);
    EXPECT_EQ(client.clientCbMap_.begin()->second.GetRefPtr(), previous.GetRefPtr());
}

/**
 * @tc.name: NativeDataFabricAddressClientTest_040
 * @tc.desc: testcase of ResetProxy replacing an existing SA status subscription
 * @tc.type: FUNC
 * @tc.author: agent
 */
HWTEST_F(DataFabricAddressClientTest, NativeDataFabricAddressClientTest_040, TestSize.Level0)
{
    sptr<MockRemoteObject> remote = new MockRemoteObject();
    remote->isProxy_ = true;
    auto& client = DataFabricAddressClient::GetInstance();
    client.proxy_ = new DataFabricAddressProxy(remote);
    client.deathRecipient_ = new DataFabricAddressClient::ServiceDeathRecipient();
    client.SAStatusCallback_ = new DataFabricAddressClient::SAStatusChange();
    client.connectState_.store(DataFabricAddressClient::ConnectState::CONNECTED);

    client.ResetProxy(wptr<IRemoteObject>(remote));

    EXPECT_TRUE(client.proxy_ == nullptr);
    EXPECT_TRUE(client.SAStatusCallback_ != nullptr);
}

/**
 * @tc.name: NativeDataFabricAddressClientTest_041
 * @tc.desc: testcase of ResubscribeAll stopping when the service is still unavailable
 * @tc.type: FUNC
 * @tc.author: agent
 */
HWTEST_F(DataFabricAddressClientTest, NativeDataFabricAddressClientTest_041, TestSize.Level0)
{
    sptr<MockRemoteObject> remote = new MockRemoteObject();
    ExpectSuccessConnect(remote);
    const DataFabricAddressParams params = CreateParams(BusinessScenario::SCENARIO_NAVIGATION_COMMUTE,
        ActionType::SUBSCRIPTION, { CreateLocationInfo(LabelType::HOME, CoordinateSystemType::WGS84, 1.0, 2.0) });
    auto& client = DataFabricAddressClient::GetInstance();
    ASSERT_EQ(client.Subscribe(params, listener_), RUN_OK);
    ASSERT_EQ(featureRemote_->subscribeCount_, 1);

    client.ResetProxy(wptr<IRemoteObject>(featureRemote_));
    ON_CALL(*samgr_, CheckSystemAbility(DISTRIBUTED_KV_DATA_SERVICE_ABILITY_ID))
        .WillByDefault(Return(sptr<IRemoteObject>()));
    ON_CALL(*samgr_, LoadSystemAbility(DISTRIBUTED_KV_DATA_SERVICE_ABILITY_ID, An<int32_t>()))
        .WillByDefault(Return(sptr<IRemoteObject>()));

    client.ResubscribeAll();

    EXPECT_EQ(featureRemote_->subscribeCount_, 1);
}

/**
 * @tc.name: NativeDataFabricAddressClientTest_042
 * @tc.desc: testcase of ResubscribeAll keeping the cache when the proxy subscribe fails
 * @tc.type: FUNC
 * @tc.author: agent
 */
HWTEST_F(DataFabricAddressClientTest, NativeDataFabricAddressClientTest_042, TestSize.Level0)
{
    sptr<MockRemoteObject> remote = new MockRemoteObject();
    ExpectSuccessConnect(remote);
    const DataFabricAddressParams params = CreateParams(BusinessScenario::SCENARIO_NAVIGATION_COMMUTE,
        ActionType::SUBSCRIPTION, { CreateLocationInfo(LabelType::HOME, CoordinateSystemType::WGS84, 1.0, 2.0) });
    auto& client = DataFabricAddressClient::GetInstance();
    ASSERT_EQ(client.Subscribe(params, listener_), RUN_OK);
    ASSERT_EQ(featureRemote_->subscribeCount_, 1);

    featureRemote_->sendRequestResult_ = -1;
    client.ResubscribeAll();

    EXPECT_EQ(featureRemote_->subscribeCount_, 2);
    EXPECT_EQ(client.clientCbMap_.size(), 1u);
}

/**
 * @tc.name: NativeDataFabricAddressClientTest_043
 * @tc.desc: testcase of CleanupResubscribedSubscription unsubscribing a cancelled subscription
 * @tc.type: FUNC
 * @tc.author: agent
 */
HWTEST_F(DataFabricAddressClientTest, NativeDataFabricAddressClientTest_043, TestSize.Level0)
{
    sptr<MockRemoteObject> remote = new MockRemoteObject();
    ExpectSuccessConnect(remote);
    const DataFabricAddressParams params = CreateParams(BusinessScenario::SCENARIO_NAVIGATION_COMMUTE,
        ActionType::SUBSCRIPTION, { CreateLocationInfo(LabelType::HOME, CoordinateSystemType::WGS84, 1.0, 2.0) });
    auto& client = DataFabricAddressClient::GetInstance();
    ASSERT_EQ(client.Subscribe(params, listener_), RUN_OK);
    client.clientCbMap_.erase(params);

    client.CleanupResubscribedSubscription(params);

    EXPECT_EQ(featureRemote_->unsubscribeCount_, 1);
    EXPECT_TRUE(client.clientCbMap_.empty());
}

/**
 * @tc.name: NativeDataFabricAddressClientTest_044
 * @tc.desc: testcase of CleanupResubscribedSubscription restoring a newer subscription
 * @tc.type: FUNC
 * @tc.author: agent
 */
HWTEST_F(DataFabricAddressClientTest, NativeDataFabricAddressClientTest_044, TestSize.Level0)
{
    sptr<MockRemoteObject> remote = new MockRemoteObject();
    ExpectSuccessConnect(remote);
    const DataFabricAddressParams params = CreateParams(BusinessScenario::SCENARIO_NAVIGATION_COMMUTE,
        ActionType::SUBSCRIPTION, { CreateLocationInfo(LabelType::HOME, CoordinateSystemType::WGS84, 1.0, 2.0) });
    auto& client = DataFabricAddressClient::GetInstance();
    ASSERT_EQ(client.Subscribe(params, listener_), RUN_OK);
    client.clientCbMap_.erase(params);
    sptr<DataFabricAddressCallback> current = new DataFabricAddressCallback(listener_);
    featureRemote_->sendRequestHook_ = [&client, &params, &current](uint32_t code) {
        if (code == static_cast<uint32_t>(IDataFabricAddressService::RemoteOperation::UNSUBSCRIBE)) {
            std::lock_guard<std::mutex> lock(client.callbackMutex_);
            client.clientCbMap_.emplace(params, current);
        }
    };

    client.CleanupResubscribedSubscription(params);

    auto iter = client.clientCbMap_.find(params);
    ASSERT_TRUE(iter != client.clientCbMap_.end());
    EXPECT_EQ(iter->second.GetRefPtr(), current.GetRefPtr());
    EXPECT_EQ(featureRemote_->unsubscribeCount_, 1);
    EXPECT_EQ(featureRemote_->subscribeCount_, 2);
    featureRemote_->sendRequestHook_ = nullptr;
}

/**
 * @tc.name: NativeDataFabricAddressClientTest_045
 * @tc.desc: testcase of CleanupResubscribedSubscription logging logout failures and restore failure
 * @tc.type: FUNC
 * @tc.author: agent
 */
HWTEST_F(DataFabricAddressClientTest, NativeDataFabricAddressClientTest_045, TestSize.Level0)
{
    sptr<MockRemoteObject> remote = new MockRemoteObject();
    ExpectSuccessConnect(remote);
    const DataFabricAddressParams params = CreateParams(BusinessScenario::SCENARIO_NAVIGATION_COMMUTE,
        ActionType::SUBSCRIPTION, { CreateLocationInfo(LabelType::HOME, CoordinateSystemType::WGS84, 1.0, 2.0) });
    auto& client = DataFabricAddressClient::GetInstance();
    ASSERT_EQ(client.Subscribe(params, listener_), RUN_OK);
    client.clientCbMap_.erase(params);
    sptr<DataFabricAddressCallback> current = new DataFabricAddressCallback(listener_);
    featureRemote_->sendRequestHook_ = [&client, &params, &current, this](uint32_t code) {
        if (code == static_cast<uint32_t>(IDataFabricAddressService::RemoteOperation::UNSUBSCRIBE)) {
            {
                std::lock_guard<std::mutex> lock(client.callbackMutex_);
                client.clientCbMap_.emplace(params, current);
            }
            featureRemote_->sendRequestResult_ = -1;
        }
    };

    client.CleanupResubscribedSubscription(params);

    auto iter = client.clientCbMap_.find(params);
    ASSERT_TRUE(iter != client.clientCbMap_.end());
    EXPECT_EQ(iter->second.GetRefPtr(), current.GetRefPtr());
    EXPECT_EQ(featureRemote_->unsubscribeCount_, 1);
    EXPECT_EQ(featureRemote_->subscribeCount_, 2);
    featureRemote_->sendRequestHook_ = nullptr;
}

/**
 * @tc.name: NativeDataFabricAddressClientTest_046
 * @tc.desc: testcase of CleanupResubscribedSubscription returning when the proxy is null
 * @tc.type: FUNC
 * @tc.author: agent
 */
HWTEST_F(DataFabricAddressClientTest, NativeDataFabricAddressClientTest_046, TestSize.Level0)
{
    sptr<MockRemoteObject> remote = new MockRemoteObject();
    ExpectSuccessConnect(remote);
    const DataFabricAddressParams params = CreateParams(BusinessScenario::SCENARIO_NAVIGATION_COMMUTE,
        ActionType::SUBSCRIPTION, { CreateLocationInfo(LabelType::HOME, CoordinateSystemType::WGS84, 1.0, 2.0) });
    auto& client = DataFabricAddressClient::GetInstance();
    ASSERT_EQ(client.Subscribe(params, listener_), RUN_OK);
    client.clientCbMap_.erase(params);
    client.proxy_ = nullptr;

    client.CleanupResubscribedSubscription(params);

    EXPECT_EQ(featureRemote_->unsubscribeCount_, 0);
}

/**
 * @tc.name: NativeDataFabricAddressClientTest_047
 * @tc.desc: testcase of Connect reconnecting when the cached proxy has no remote object
 * @tc.type: FUNC
 * @tc.author: agent
 */
HWTEST_F(DataFabricAddressClientTest, NativeDataFabricAddressClientTest_047, TestSize.Level0)
{
    sptr<MockRemoteObject> remote = new MockRemoteObject();
    ExpectSuccessConnect(remote);
    auto& client = DataFabricAddressClient::GetInstance();
    sptr<IRemoteObject> nullRemote;
    client.proxy_ = new DataFabricAddressProxy(nullRemote);
    client.deathRecipient_ = new DataFabricAddressClient::ServiceDeathRecipient();
    client.connectState_.store(DataFabricAddressClient::ConnectState::DISCONNECTED);

    EXPECT_TRUE(client.Connect(false));
    EXPECT_TRUE(client.proxy_ != nullptr);
    EXPECT_FALSE(featureRemote_->removedDeathRecipient_);
}

/**
 * @tc.name: NativeDataFabricAddressClientTest_048
 * @tc.desc: testcase of ConnectProxy when the nothrow proxy allocation returns null
 * @tc.type: FUNC
 * @tc.author: agent
 */
HWTEST_F(DataFabricAddressClientTest, NativeDataFabricAddressClientTest_048, TestSize.Level0)
{
    sptr<MockRemoteObject> remote = new MockRemoteObject();
    ExpectSuccessConnect(remote);
    auto& client = DataFabricAddressClient::GetInstance();

    g_failProxyAllocation = true;
    const bool result = client.ConnectProxy();
    g_failProxyAllocation = false;

    EXPECT_FALSE(result);
    EXPECT_TRUE(client.proxy_ == nullptr);
}
} // namespace
