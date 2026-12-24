    return thiz;
}

template<typename T> bool CheckNumberType(double input)
{
    if (input > (std::numeric_limits<T>::max)() || input < (std::numeric_limits<T>::min)()) {
        return false;
    }
    return true;
}

int ParseString(napi_env env, napi_value jsStr, std::string &output, const unsigned int maxLength)
{
    size_t strBufferSize = 0;
    napi_status status = napi_get_value_string_utf8(env, jsStr, nullptr, 0, &strBufferSize);
    if (status != napi_ok) {
        LOG_ERROR("GetString: get strBufferSize failed, status = %{public}d", status);
        return ERR;
    }
    if (strBufferSize > maxLength) {
        LOG_ERROR("GetString: string over maximum length.");
        return ERR;
    }
    char *str = new (std::nothrow) char[strBufferSize + 1];
    if (str == nullptr) {
        LOG_ERROR("GetString: new failed");
        return ERR;
    }
    size_t valueSize = 0;
    status = napi_get_value_string_utf8(env, jsStr, str, strBufferSize + 1, &valueSize);
    if (status != napi_ok) {
        LOG_ERROR("GetString: get jsVal failed, status = %{public}d", status);
        delete[] str;
        return ERR;
    }
    str[valueSize] = 0;
    output = std::string(str);
    delete[] str;
    return OK;
}

napi_value StorageProxy::GetValueSync(napi_env env, napi_callback_info info)
{
    napi_value thiz = nullptr;
    size_t argc = 2; // arg count
    napi_value args[2] = { 0 };

    NAPI_CALL(env, napi_get_cb_info(env, info, &argc, args, &thiz, nullptr));
    // Check if the number of arguments is 2
    NAPI_ASSERT(env, argc == 2, "Wrong number of arguments");
    // get value type
    napi_valuetype valueType = napi_undefined;
    NAPI_CALL(env, napi_typeof(env, args[0], &valueType));
    NAPI_ASSERT(env, valueType == napi_string, "type mismatch for key");

    // get input key
    std::string key;
    NAPI_ASSERT(env, ParseString(env, args[0], key, MAX_KEY_LENGTH) == E_OK, "ParseString failed");
    StorageProxy *obj = nullptr;
    NAPI_CALL(env, napi_unwrap(env, thiz, reinterpret_cast<void **>(&obj)));
    NAPI_ASSERT(env, (obj != nullptr && obj->value_ != nullptr), "unwrap null native pointer");

    napi_value output = nullptr;
    NAPI_CALL(env, napi_typeof(env, args[1], &valueType));
    if (valueType == napi_number) {
        double value = 0.0;
        NAPI_CALL(env, napi_get_value_double(env, args[1], &value));
        double result = obj->value_->GetDouble(key, value);
        NAPI_CALL(env, napi_create_double(env, result, &output)); // double
    } else if (valueType == napi_string) {
        char *value = new (std::nothrow) char[MAX_VALUE_LENGTH];
        if (value == nullptr) {
            LOG_ERROR("StorageProxy::GetValueSync new failed, value is nullptr");
            return nullptr;
        }
        size_t valueSize = 0;
        napi_get_value_string_utf8(env, args[1], value, MAX_VALUE_LENGTH, &valueSize);
        // get value
        std::string result = obj->value_->GetString(key, value);
        delete[] value;
        NAPI_CALL(env, napi_create_string_utf8(env, result.c_str(), result.size(), &output));
    } else if (valueType == napi_boolean) {
        bool value = false;
        NAPI_CALL(env, napi_get_value_bool(env, args[1], &value));
        // get value
        bool result = obj->value_->GetBool(key, value);
        NAPI_CALL(env, napi_get_boolean(env, result, &output));
    } else {
        NAPI_ASSERT(env, false, "Wrong second parameter type");
    }
    return output;
}

int ParseKey(const napi_env env, const napi_value arg, std::shared_ptr<StorageAysncContext> asyncContext)
{
    napi_valuetype keyType = napi_undefined;
    napi_typeof(env, arg, &keyType);
    if (keyType != napi_string) {
        LOG_ERROR("ParseKey: key type must be string.");
        std::shared_ptr<JSError> paramError = std::make_shared<ParamTypeError>("The key must be string.");
        asyncContext->SetError(paramError);
        return ERR;
    }
    size_t keyBufferSize = 0;
    napi_status status = napi_get_value_string_utf8(env, arg, nullptr, 0, &keyBufferSize);
    if (status != napi_ok) {
        LOG_ERROR("ParseKey: get keyBufferSize failed");
        std::shared_ptr<JSError> paramError = std::make_shared<ParamTypeError>("Failed to get keyBufferSize.");
        asyncContext->SetError(paramError);
        return ERR;
    }
    if (keyBufferSize > MAX_KEY_LENGTH) {
        LOG_ERROR("the length of the key is over maximum length.");
        std::shared_ptr<JSError> paramError = std::make_shared<ParamTypeError>("The key must be less than 1024 bytes.");
        asyncContext->SetError(paramError);
        return ERR;
    }
    // get input key
    char *key = new (std::nothrow) char[keyBufferSize + 1];
    if (key == nullptr) {
        return ERR;
    }
    size_t keySize = 0;
    status = napi_get_value_string_utf8(env, arg, key, keyBufferSize + 1, &keySize);
    if (status != napi_ok) {
        LOG_ERROR("ParseKey: get keySize failed");
        std::shared_ptr<JSError> paramError = std::make_shared<ParamTypeError>("Failed to get keySize.");
        asyncContext->SetError(paramError);
        delete[] key;
        return ERR;
    }
    key[keySize] = 0;
    asyncContext->key = std::string(key);
    delete[] key;
    return OK;
}

int ParseDefValue(const napi_env env, const napi_value jsVal, std::shared_ptr<StorageAysncContext> asyncContext)
{
    napi_valuetype valueType = napi_undefined;
    napi_typeof(env, jsVal, &valueType);
    if (valueType == napi_number) {
        double number = 0.0;
        if (JSUtils::Convert2NativeValue(env, jsVal, number) != E_OK) {
            LOG_ERROR("ParseDefValue Convert2NativeValue error");
            std::shared_ptr<JSError> paramError =
                std::make_shared<ParamTypeError>("The type of value must be ValueType.");
            asyncContext->SetError(paramError);
            return ERR;
        }
        asyncContext->defValue = number;
    } else if (valueType == napi_string) {
        std::string str;
        auto ret = JSUtils::Convert2NativeValue(env, jsVal, str);
        if (ret != E_OK) {
            LOG_ERROR("ParseDefValue Convert2NativeValue error");
            if (ret == EXCEED_MAX_LENGTH) {
                std::shared_ptr<JSError> paramError =
                    std::make_shared<ParamTypeError>("The value must be less than 16 * 1024 * 1024 bytes.");
                asyncContext->SetError(paramError);
                return ERR;
            }
            std::shared_ptr<JSError> paramError =
                std::make_shared<ParamTypeError>("The type of value must be ValueType.");
            asyncContext->SetError(paramError);
            return ERR;
        }
        asyncContext->defValue = str;
    } else if (valueType == napi_boolean) {
        bool bValue = false;
        if (JSUtils::Convert2NativeValue(env, jsVal, bValue) != E_OK) {
            LOG_ERROR("ParseDefValue Convert2NativeValue error");
            std::shared_ptr<JSError> paramError =
                std::make_shared<ParamTypeError>("The type of value must be ValueType.");
            asyncContext->SetError(paramError);
            return ERR;
        }
        asyncContext->defValue = bValue;
    } else {
        LOG_ERROR("Wrong second parameter type");
        std::shared_ptr<JSError> paramError =
            std::make_shared<ParamTypeError>("The type of value must be ValueType.");
        asyncContext->SetError(paramError);
        return ERR;
    }
    return OK;
}

napi_value StorageProxy::GetValue(napi_env env, napi_callback_info info)
{
    LOG_DEBUG("GetValue start");
    auto context = std::make_shared<StorageAysncContext>();
    auto input = [context](napi_env env, size_t argc, napi_value *argv, napi_value self) {
        PRE_CHECK_RETURN_VOID_SET(argc == 2, std::make_shared<ParamNumError>("2 or 3"));
        PRE_CHECK_RETURN_VOID(ParseKey(env, argv[0], context) == OK);
        PRE_CHECK_RETURN_VOID(ParseDefValue(env, argv[1], context) == OK);
        napi_unwrap(env, self, &context->boundObj);
        PRE_CHECK_RETURN_VOID_SET(context->boundObj != nullptr,
            std::make_shared<InnerError>("Failed to unwrap when getting value."));
    };
    auto exec = [context]() -> int {
        int errCode = OK;
        StorageProxy *obj = reinterpret_cast<StorageProxy *>(context->boundObj);
        if (context->defValue.IsBool()) {
            bool tmpValue = (bool)obj->value_->GetBool(context->key, context->defValue);
            context->defValue = PreferencesValue(tmpValue);
        } else if (context->defValue.IsString()) {
            std::string tmpValue = obj->value_->GetString(context->key, context->defValue);
            context->defValue = PreferencesValue(tmpValue);
        } else if (context->defValue.IsDouble()) {
            double tmpValue = obj->value_->GetDouble(context->key, context->defValue);
            context->defValue = PreferencesValue(tmpValue);
        } else {
            errCode = ERR;
        }
    
        return errCode;
    };
    auto output = [context](napi_env env, napi_value &result) {
        int errCode = OK;
        if (context->defValue.IsBool()) {
            napi_get_boolean(context->env_, context->defValue, &result);
        } else if (context->defValue.IsString()) {
            std::string tempStr = (std::string)context->defValue;
            napi_create_string_utf8(context->env_, tempStr.c_str(), tempStr.size(), &result);
        } else if (context->defValue.IsDouble()) {
            napi_create_double(context->env_, context->defValue, &result);
        } else {
            errCode = ERR;
        }
        PRE_CHECK_RETURN_VOID_SET(errCode == OK, std::make_shared<InnerError>("type error in get value."));
    };
    context->SetAction(env, info, input, exec, output);
    
    PRE_CHECK_RETURN_NULL(context->error == nullptr || context->error->GetCode() == OK);
    return AsyncCall::Call(env, context, "GetValue");
}

napi_value StorageProxy::SetValueSync(napi_env env, napi_callback_info info)
{
    napi_value thiz = nullptr;
    size_t argc = 2;
    napi_value args[2] = { 0 };

    LOG_DEBUG("SETVALUE");
    NAPI_CALL(env, napi_get_cb_info(env, info, &argc, args, &thiz, nullptr));
    // Check if the number of arguments is 2
    NAPI_ASSERT(env, argc == 2, "Wrong number of arguments");
    // get value type
    napi_valuetype valueType = napi_undefined;
    NAPI_CALL(env, napi_typeof(env, args[0], &valueType));
    NAPI_ASSERT(env, valueType == napi_string, "type mismatch for key");
    
    std::string key;
    NAPI_ASSERT(env, ParseString(env, args[0], key, MAX_KEY_LENGTH) == E_OK, "ParseString failed");
    
    StorageProxy *obj = nullptr;
    NAPI_CALL(env, napi_unwrap(env, thiz, reinterpret_cast<void **>(&obj)));
    NAPI_ASSERT(env, (obj != nullptr && obj->value_ != nullptr), "unwrap null native pointer");

    NAPI_CALL(env, napi_typeof(env, args[1], &valueType));
    if (valueType == napi_number) {
        double value = 0.0;
        NAPI_CALL(env, napi_get_value_double(env, args[1], &value));
        NAPI_ASSERT(env, obj->value_->PutDouble(key, value) == E_OK, "call PutDouble failed");
    } else if (valueType == napi_string) {
        std::string value;
        NAPI_ASSERT(env, ParseString(env, args[1], value, MAX_VALUE_LENGTH) == E_OK, "ParseString failed");
        NAPI_ASSERT(env, obj->value_->PutString(key, value) == E_OK, "call PutString failed");
    } else if (valueType == napi_boolean) {
        bool value = false;
        NAPI_CALL(env, napi_get_value_bool(env, args[1], &value));
        // get value
        NAPI_ASSERT(env, obj->value_->PutBool(key, value) == E_OK, "call PutBool failed");
    } else {
        NAPI_ASSERT(env, false, "Wrong second parameter type");
    }
    return nullptr;
}

napi_value StorageProxy::SetValue(napi_env env, napi_callback_info info)
{
    LOG_DEBUG("SetValue start");
    auto context = std::make_shared<StorageAysncContext>();
    auto input = [context](napi_env env, size_t argc, napi_value *argv, napi_value self) {
        PRE_CHECK_RETURN_VOID_SET(argc == 2, std::make_shared<ParamNumError>("2 or 3"));
        PRE_CHECK_RETURN_VOID(ParseKey(env, argv[0], context) == OK);
        PRE_CHECK_RETURN_VOID(ParseDefValue(env, argv[1], context) == OK);
        napi_unwrap(env, self, &context->boundObj);
        PRE_CHECK_RETURN_VOID_SET(context->boundObj != nullptr,
            std::make_shared<InnerError>("Failed to unwrap when setting value."));
    };
    auto exec = [context]() -> int {
        int errCode = OK;
        StorageProxy *obj = reinterpret_cast<StorageProxy *>(context->boundObj);
        if (context->defValue.IsBool()) {
            errCode = obj->value_->PutBool(context->key, context->defValue);
        } else if (context->defValue.IsString()) {
            errCode = obj->value_->PutString(context->key, context->defValue);
        } else if (context->defValue.IsDouble()) {
            errCode = obj->value_->PutDouble(context->key, context->defValue);
        } else {
            errCode = ERR;
        }
        return errCode;
    };
    auto output = [context](napi_env env, napi_value &result) {
        napi_status status = napi_get_undefined(context->env_, &result);
        PRE_CHECK_RETURN_VOID_SET(status == napi_ok,
            std::make_shared<InnerError>("Failed to get undefined when setting value."));
    };
    context->SetAction(env, info, input, exec, output);
    
    PRE_CHECK_RETURN_NULL(context->error == nullptr || context->error->GetCode() == OK);
    return AsyncCall::Call(env, context, "SetValue");
}

napi_value StorageProxy::DeleteSync(napi_env env, napi_callback_info info)
{
    napi_value thiz = nullptr;
    size_t argc = 1;
    napi_value args[1] = { 0 };
    NAPI_CALL(env, napi_get_cb_info(env, info, &argc, args, &thiz, nullptr));
    NAPI_ASSERT(env, argc == 1, "Wrong number of arguments");
    // get value type
    napi_valuetype valueType;
    NAPI_CALL(env, napi_typeof(env, args[0], &valueType));
    NAPI_ASSERT(env, valueType == napi_string, "type mismatch for key");

    std::string key;
    NAPI_ASSERT(env, ParseString(env, args[0], key, MAX_KEY_LENGTH) == E_OK, "ParseString failed");
    StorageProxy *obj = nullptr;
    NAPI_CALL(env, napi_unwrap(env, thiz, reinterpret_cast<void **>(&obj)));
    int result = obj->value_->Delete(key);
    NAPI_ASSERT(env, result == E_OK, "call Delete failed");
    LOG_DEBUG("Delete");
    return nullptr;
}

napi_value StorageProxy::Delete(napi_env env, napi_callback_info info)
{
    LOG_DEBUG("Delete start");
    auto context = std::make_shared<StorageAysncContext>();
    auto input = [context](napi_env env, size_t argc, napi_value *argv, napi_value self) {
        PRE_CHECK_RETURN_VOID_SET(argc == 1, std::make_shared<ParamNumError>("1 or 2"));
        PRE_CHECK_RETURN_VOID(ParseKey(env, argv[0], context) == OK);
        napi_unwrap(env, self, &context->boundObj);
        PRE_CHECK_RETURN_VOID_SET(context->boundObj != nullptr,
            std::make_shared<InnerError>("Failed to unwrap when deleting value."));
    };
    auto exec = [context]() -> int {
        StorageProxy *obj = reinterpret_cast<StorageProxy *>(context->boundObj);
        int errCode = obj->value_->Delete(context->key);
        return errCode;
    };
    auto output = [context](napi_env env, napi_value &result) {
        napi_status status = napi_get_undefined(context->env_, &result);
        PRE_CHECK_RETURN_VOID_SET(status == napi_ok,
            std::make_shared<InnerError>("Failed to get undefined when deleting value."));
    };
    context->SetAction(env, info, input, exec, output);
    
    PRE_CHECK_RETURN_NULL(context->error == nullptr || context->error->GetCode() == OK);
    return AsyncCall::Call(env, context, "Delete");
}

napi_value StorageProxy::HasKeySync(napi_env env, napi_callback_info info)
{
    napi_value thiz = nullptr;
    size_t argc = 1;
    napi_value args[1] = { 0 };
    NAPI_CALL(env, napi_get_cb_info(env, info, &argc, args, &thiz, nullptr));
    NAPI_ASSERT(env, argc == 1, "Wrong number of arguments");
    // get value type
    napi_valuetype valueType;
    NAPI_CALL(env, napi_typeof(env, args[0], &valueType));
    NAPI_ASSERT(env, valueType == napi_string, "type mismatch for key");
    
    std::string key;
    NAPI_ASSERT(env, ParseString(env, args[0], key, MAX_KEY_LENGTH) == E_OK, "ParseString failed");
    StorageProxy *obj = nullptr;
    NAPI_CALL(env, napi_unwrap(env, thiz, reinterpret_cast<void **>(&obj)));
    bool result = obj->value_->HasKey(key);
    napi_value output = nullptr;
    NAPI_CALL(env, napi_get_boolean(env, result, &output));
    LOG_DEBUG("HasKey");
    return output;
}

napi_value StorageProxy::HasKey(napi_env env, napi_callback_info info)
{
    LOG_DEBUG("HasKeySync start");
    auto context = std::make_shared<StorageAysncContext>();
    auto input = [context](napi_env env, size_t argc, napi_value *argv, napi_value self) {
        PRE_CHECK_RETURN_VOID_SET(argc == 1, std::make_shared<ParamNumError>("1 or 2"));
        PRE_CHECK_RETURN_VOID(ParseKey(env, argv[0], context) == OK);
        napi_unwrap(env, self, &context->boundObj);
        PRE_CHECK_RETURN_VOID_SET(context->boundObj != nullptr,
            std::make_shared<InnerError>("Failed to unwrap when having key."));
    };
    auto exec = [context]() -> int {
        StorageProxy *obj = reinterpret_cast<StorageProxy *>(context->boundObj);
        context->hasKey = obj->value_->HasKey(context->key);

        return OK;
    };
    auto output = [context](napi_env env, napi_value &result) {
        napi_status status = napi_get_boolean(context->env_, context->hasKey, &result);
        PRE_CHECK_RETURN_VOID_SET(status == napi_ok,
            std::make_shared<InnerError>("Failed to get boolean when having key."));
    };
    context->SetAction(env, info, input, exec, output);
    
    PRE_CHECK_RETURN_NULL(context->error == nullptr || context->error->GetCode() == OK);
    return AsyncCall::Call(env, context, "HasKey");
}

napi_value StorageProxy::Flush(napi_env env, napi_callback_info info)
{
    LOG_DEBUG("Flush start");
    auto context = std::make_shared<StorageAysncContext>();
    auto input = [context](napi_env env, size_t argc, napi_value *argv, napi_value self) {
        PRE_CHECK_RETURN_VOID_SET(argc == 0, std::make_shared<ParamNumError>("0 or 1"));
        napi_unwrap(env, self, &context->boundObj);
        PRE_CHECK_RETURN_VOID_SET(context->boundObj != nullptr,
            std::make_shared<InnerError>("Failed to unwrap when flushing."));
    };
    auto exec = [context]() -> int {
        StorageProxy *obj = reinterpret_cast<StorageProxy *>(context->boundObj);
        return obj->value_->FlushSync();
    };
    auto output = [context](napi_env env, napi_value &result) {
        napi_status status = napi_get_undefined(context->env_, &result);
        PRE_CHECK_RETURN_VOID_SET(status == napi_ok,
            std::make_shared<InnerError>("Failed to get undefined when flushing."));
    };
    context->SetAction(env, info, input, exec, output);
    
    PRE_CHECK_RETURN_NULL(context->error == nullptr || context->error->GetCode() == OK);
    return AsyncCall::Call(env, context, "Flush");
}

napi_value StorageProxy::FlushSync(napi_env env, napi_callback_info info)
{
    napi_value thiz = nullptr;
    NAPI_CALL(env, napi_get_cb_info(env, info, nullptr, nullptr, &thiz, nullptr));
    StorageProxy *obj = nullptr;
    NAPI_CALL(env, napi_unwrap(env, thiz, reinterpret_cast<void **>(&obj)));
    int result = obj->value_->FlushSync();
    napi_value output = nullptr;
    NAPI_CALL(env, napi_create_int64(env, result, &output));
    LOG_DEBUG("FlushSync");
    return output;
}

napi_value StorageProxy::ClearSync(napi_env env, napi_callback_info info)
{
    napi_value thiz = nullptr;
    NAPI_CALL(env, napi_get_cb_info(env, info, nullptr, nullptr, &thiz, nullptr));
    StorageProxy *obj = nullptr;
    NAPI_CALL(env, napi_unwrap(env, thiz, reinterpret_cast<void **>(&obj)));
    int result = obj->value_->Clear();
    NAPI_ASSERT(env, result == E_OK, "call Clear failed");
    LOG_DEBUG("Clear");
    return nullptr;
}

napi_value StorageProxy::Clear(napi_env env, napi_callback_info info)
{
    LOG_DEBUG("Flush start");
    auto context = std::make_shared<StorageAysncContext>();
    auto input = [context](napi_env env, size_t argc, napi_value *argv, napi_value self) {
        PRE_CHECK_RETURN_VOID_SET(argc == 0, std::make_shared<ParamNumError>("0 or 1"));
        napi_unwrap(env, self, &context->boundObj);
        PRE_CHECK_RETURN_VOID_SET(context->boundObj != nullptr,
            std::make_shared<InnerError>("Failed to unwrap when clearing."));
    };
    auto exec = [context]() -> int {
        StorageProxy *obj = reinterpret_cast<StorageProxy *>(context->boundObj);
        return obj->value_->Clear();
    };
    auto output = [context](napi_env env, napi_value &result) {
        napi_status status = napi_get_undefined(context->env_, &result);
        PRE_CHECK_RETURN_VOID_SET(status == napi_ok,
            std::make_shared<InnerError>("Failed to get undefined when clearing."));
    };
    context->SetAction(env, info, input, exec, output);
    
    PRE_CHECK_RETURN_NULL(context->error == nullptr || context->error->GetCode() == OK);
    return AsyncCall::Call(env, context, "Clear");
}

napi_value StorageProxy::RegisterObserver(napi_env env, napi_callback_info info)
{
    napi_value thiz = nullptr;
    size_t argc = 2;
    napi_value args[2] = { 0 };

    NAPI_CALL(env, napi_get_cb_info(env, info, &argc, args, &thiz, nullptr));
    napi_valuetype type;
    NAPI_CALL(env, napi_typeof(env, args[0], &type));
    NAPI_ASSERT(env, type == napi_string, "type should be 'change'");

    std::string change;
    int ret = JSUtils::Convert2NativeValue(env, args[0], change);
    NAPI_ASSERT(env, ret == OK && change == "change", "type should be 'change'");

    NAPI_CALL(env, napi_typeof(env, args[1], &type));
    NAPI_ASSERT(env, type == napi_function, "observer not function type");

    StorageProxy *obj = nullptr;
    NAPI_CALL(env, napi_unwrap(env, thiz, reinterpret_cast<void **>(&obj)));
    obj->RegisterObserver(args[1]);

    return nullptr;
}

napi_value StorageProxy::UnRegisterObserver(napi_env env, napi_callback_info info)
{
    napi_value thiz = nullptr;
    size_t argc = 2;
    napi_value args[2] = { 0 };

    NAPI_CALL(env, napi_get_cb_info(env, info, &argc, args, &thiz, nullptr));
    napi_valuetype type;
    NAPI_CALL(env, napi_typeof(env, args[0], &type));
    NAPI_ASSERT(env, type == napi_string, "key not string type");

    std::string change;
    int ret = JSUtils::Convert2NativeValue(env, args[0], change);
    NAPI_ASSERT(env, ret == OK && change == "change", "type should be 'change'");

    NAPI_CALL(env, napi_typeof(env, args[1], &type));
    NAPI_ASSERT(env, type == napi_function, "observer not function type");

    StorageProxy *obj = nullptr;
    NAPI_CALL(env, napi_unwrap(env, thiz, reinterpret_cast<void **>(&obj)));
    obj->UnRegisterObserver(args[1]);

    return nullptr;
}

bool StorageProxy::HasRegisteredObserver(napi_value callback)
{
    std::lock_guard<std::mutex> lck(listMutex_);
    for (auto &it : dataObserver_) {
        if (JSUtils::Equals(env_, callback, it->GetCallback())) {
            LOG_INFO("The observer has already subscribed.");
            return true;
        }
    }
    return false;
}

void StorageProxy::RegisterObserver(napi_value callback)
{
    if (!HasRegisteredObserver(callback)) {
        auto observer = std::make_shared<JSPreferencesObserver>(uvQueue_, callback);
        value_->RegisterObserver(observer);
        dataObserver_.push_back(observer);
        LOG_DEBUG("The observer subscribed success.");
    }
}

void StorageProxy::UnRegisterObserver(napi_value callback)
{
    std::lock_guard<std::mutex> lck(listMutex_);
    auto it = dataObserver_.begin();
    while (it != dataObserver_.end()) {
        if (!JSUtils::Equals(env_, callback, (*it)->GetCallback())) {
            ++it;
            continue; // specified observer and not current iterator
        }
        value_->UnRegisterObserver(*it);
        it = dataObserver_.erase(it);
        LOG_DEBUG("The observer unsubscribed success.");
    }
}
} // namespace StorageJsKit
} // namespace OHOS

/*
 * Copyright (c) 2024 Huawei Device Co., Ltd.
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

#include "oh_preferences.h"

#include "application_context.h"
#include "oh_convertor.h"
#include "log_print.h"
#include "oh_preferences_err_code.h"
#include "oh_preferences_impl.h"
#include "oh_preferences_value_impl.h"
#include "oh_preferences_value.h"
#include "preferences_file_operation.h"
#include "preferences_helper.h"
#include "preferences_observer.h"
#include "securec.h"

using namespace OHOS::PreferencesNdk;
using namespace OHOS::AbilityRuntime;
using RegisterMode = OHOS::NativePreferences::PreferencesObserver::RegisterMode;

OH_PreferencesImpl::OH_PreferencesImpl
    (std::shared_ptr<OHOS::NativePreferences::Preferences> preferences) : preferences_(preferences)
{
}

bool NDKPreferencesUtils::PreferencesStructValidCheck(int64_t originCid, int64_t targetCid)
{
    if (originCid != targetCid) {
        LOG_ERROR("cid check failed, ori cid: %{public}ld, target cid: %{public}ld", static_cast<long>(originCid),
            static_cast<long>(targetCid));
        return false;
    }
    return true;
}

std::pair<int, std::string> GetPreferencesDir(OH_PreferencesOption *options)
{
    auto context = OHOS::AbilityRuntime::Context::GetApplicationContext();
    if (context == nullptr) {
        LOG_ERROR("get application context go wrong");
        return { OH_Preferences_ErrCode::PREFERENCES_ERROR_STORAGE, "" };
    }
    if (options->GetDataGroupId().empty()) {
        return { OH_Preferences_ErrCode::PREFERENCES_OK, context->GetPreferencesDir() };
    }
    std::string stagePreferencesDir;
    int err = context->GetSystemPreferencesDir(options->GetDataGroupId(), false, stagePreferencesDir);
    if (err != 0) {
        LOG_ERROR("get system preferences dir failed, err: %{public}d", err);
        return { OH_Preferences_ErrCode::PREFERENCES_ERROR_INVALID_PARAM, stagePreferencesDir };
    }
    return { OH_Preferences_ErrCode::PREFERENCES_OK, stagePreferencesDir };
}

OH_Preferences *OH_Preferences_Open(OH_PreferencesOption *option, int *errCode)
{
    if (option == nullptr || option->fileName.empty() || !NDKPreferencesUtils::PreferencesStructValidCheck(
        option->cid, PreferencesNdkStructId::PREFERENCES_OH_OPTION_CID) || errCode == nullptr) {
        LOG_ERROR("open preference cfg error, option is null: %{public}d, fileName is null: %{public}d, "
            "errCode is null: %{public}d, err:%{public}d",
            (option == nullptr), (option == nullptr) ? 1 : option->fileName.empty(), (errCode == nullptr),
            OH_Preferences_ErrCode::PREFERENCES_ERROR_INVALID_PARAM);
        if (errCode != nullptr) {
            *errCode = OH_Preferences_ErrCode::PREFERENCES_ERROR_INVALID_PARAM;
        }
        return nullptr;
    }

    auto dirRes = GetPreferencesDir(option);
    if (dirRes.first != OH_Preferences_ErrCode::PREFERENCES_OK) {
        *errCode = dirRes.first;
        return nullptr;
    }
    std::string filePath = dirRes.second + "/" + option->GetFileName();

    Preferences_StorageType type = option->GetStorageType();
    int32_t sharedMapSize = option->GetSharedMapSize();
    bool hasSharedMapSize = option->GetHasSharedMapSize();
    OHOS::NativePreferences::Options nativeOptions(filePath, option->GetBundleName(),
        option->GetDataGroupId(), type == PREFERENCES_STORAGE_GSKV,
        static_cast<uint32_t>(sharedMapSize), hasSharedMapSize);

    int nativeErr = OHOS::NativePreferences::E_OK;
    std::shared_ptr<OHOS::NativePreferences::Preferences> innerPreferences=
        OHOS::NativePreferences::PreferencesHelper::GetPreferences(nativeOptions, nativeErr);
    *errCode = OHConvertor::NativeErrToNdk(nativeErr);
    if (innerPreferences == nullptr || *errCode != OH_Preferences_ErrCode::PREFERENCES_OK) {
        LOG_ERROR("Get native Preferences failed: %{public}s, errcode: %{public}d",
            OHOS::NativePreferences::ExtractFileName(nativeOptions.filePath).c_str(), *errCode);
        return nullptr;
    }
    OH_PreferencesImpl *preferenceImpl = new (std::nothrow) OH_PreferencesImpl(innerPreferences);
    if (preferenceImpl == nullptr) {
        innerPreferences = nullptr;
        LOG_ERROR("new impl object failed");
        *errCode = OH_Preferences_ErrCode::PREFERENCES_ERROR_MALLOC;
        return nullptr;
    }
    preferenceImpl->SetPreferencesStoreFilePath(filePath);
    preferenceImpl->cid = PreferencesNdkStructId::PREFERENCES_OH_PREFERENCES_CID;
    return static_cast<OH_Preferences *>(preferenceImpl);
}

static OH_PreferencesImpl *GetPreferencesImpl(OH_Preferences *preference)
{
    if (preference == nullptr ||
        !NDKPreferencesUtils::PreferencesStructValidCheck(
            preference->cid, PreferencesNdkStructId::PREFERENCES_OH_PREFERENCES_CID)) {
        LOG_ERROR("preference invalid, is null: %{public}d", preference == nullptr);
        return nullptr;
    }
    return static_cast<OH_PreferencesImpl *>(preference);
}

static std::shared_ptr<OHOS::NativePreferences::Preferences> GetNativePreferencesFromOH(OH_Preferences *preference)
{
    auto preferencesImpl = GetPreferencesImpl(preference);
    if (preferencesImpl == nullptr ||
        !NDKPreferencesUtils::PreferencesStructValidCheck(
            preference->cid, PreferencesNdkStructId::PREFERENCES_OH_PREFERENCES_CID)) {
        LOG_ERROR("preferences is null: %{public}d when get native preferences from ohPreferences",
            (preferencesImpl == nullptr));
        return nullptr;
    }
    std::shared_ptr<OHOS::NativePreferences::Preferences> innerPreferences = preferencesImpl->GetNativePreferences();
    if (innerPreferences== nullptr) {
        LOG_ERROR("preference not open yet");
        return nullptr;
    }
    return innerPreferences;
}

void OH_PreferencesImpl::SetPreferencesStoreFilePath(const std::string &filePath)
{
    std::unique_lock<std::shared_mutex> writeLock(mutex_);
    filePath_ = filePath;
}

std::string OH_PreferencesImpl::GetPreferencesStoreFilePath()
{
    std::shared_lock<std::shared_mutex> readLock(mutex_);
    return filePath_;
}

int OH_Preferences_Close(OH_Preferences *preference)
{
    auto preferencesImpl = GetPreferencesImpl(preference);
    if (preferencesImpl == nullptr) {
        LOG_ERROR("preferences close failed, preferences is null");
        return OH_Preferences_ErrCode::PREFERENCES_ERROR_INVALID_PARAM;
    }
    std::shared_ptr<OHOS::NativePreferences::Preferences> innerPreferences = preferencesImpl->GetNativePreferences();
    if (innerPreferences== nullptr) {
        LOG_ERROR("preference not open yet");
        return OH_Preferences_ErrCode::PREFERENCES_ERROR_INVALID_PARAM;
    }

    innerPreferences->FlushSync();

    int errCode = OHOS::NativePreferences::PreferencesHelper::RemovePreferencesFromCache(
        preferencesImpl->GetPreferencesStoreFilePath());
    if (errCode != OHOS::NativePreferences::E_OK) {
        LOG_ERROR("preference close failed: %{public}d", errCode);
        return OHConvertor::NativeErrToNdk(errCode);
    }
    delete preferencesImpl;
    return OH_Preferences_ErrCode::PREFERENCES_OK;
}

int OH_Preferences_DeletePreferences(OH_PreferencesOption *option)
{
    if (option == nullptr || option->fileName.empty() || !NDKPreferencesUtils::PreferencesStructValidCheck(
        option->cid, PreferencesNdkStructId::PREFERENCES_OH_OPTION_CID)) {
        LOG_ERROR("delete preference error, option is null: %{public}d, fileName is null: %{public}d, ",
            (option == nullptr), (option == nullptr) ? 1 : option->fileName.empty());
        return OH_Preferences_ErrCode::PREFERENCES_ERROR_INVALID_PARAM;
    }

    auto dirRes = GetPreferencesDir(option);
    if (dirRes.first != OH_Preferences_ErrCode::PREFERENCES_OK || dirRes.second.empty()) {
        return OH_Preferences_ErrCode::PREFERENCES_ERROR_INVALID_PARAM;
    }

    int errCode = OHOS::NativePreferences::PreferencesHelper::DeletePreferences(
        dirRes.second.append("/").append(option->fileName));
    return OHConvertor::NativeErrToNdk(errCode);
}

int OH_Preferences_SetValue(OH_Preferences *preference, const char *key, OH_PreferencesValue *value)
{
    std::shared_ptr<OHOS::NativePreferences::Preferences> innerPreferences = GetNativePreferencesFromOH(preference);
    if (innerPreferences== nullptr || key == nullptr || value == nullptr) {
        LOG_ERROR("set value failed, preference not open yet: %{public}d, key is null: %{public}d, "
            "value is null: %{public}d, err: %{public}d", (innerPreferences== nullptr), (key == nullptr),
            (value == nullptr), OH_Preferences_ErrCode::PREFERENCES_ERROR_INVALID_PARAM);
        return OH_Preferences_ErrCode::PREFERENCES_ERROR_INVALID_PARAM;
    }

    std::string keyStr(key);
    int errCode = innerPreferences->Put(keyStr, static_cast<OH_PreferencesValueImpl*>(value)->value_);
    if (errCode != OHOS::NativePreferences::E_OK) {
        LOG_ERROR("put value impl failed");
        return PREFERENCES_ERROR_STORAGE;
    }
    return PREFERENCES_OK;
}

int OH_Preferences_GetValue(OH_Preferences *preference, const char *key, OH_PreferencesValue **value)
{
    std::shared_ptr<OHOS::NativePreferences::Preferences> innerPreferences = GetNativePreferencesFromOH(preference);
    if (innerPreferences== nullptr || key == nullptr || value == nullptr) {
        LOG_ERROR("get value failed, preference not open yet: %{public}d, key is null: %{public}d, "
            "value is null: %{public}d, err: %{public}d", (innerPreferences== nullptr), (key == nullptr),
            (value == nullptr), OH_Preferences_ErrCode::PREFERENCES_ERROR_INVALID_PARAM);
        return OH_Preferences_ErrCode::PREFERENCES_ERROR_INVALID_PARAM;
    }

    std::string keyStr(key);
    OHOS::NativePreferences::PreferencesValue prefValue = innerPreferences->Get(keyStr,
        OHOS::NativePreferences::PreferencesValue());
    if (prefValue == nullptr) {
        LOG_ERROR("get value impl failed");
        return OH_Preferences_ErrCode::PREFERENCES_ERROR_INVALID_PARAM;
    }
    static_cast<OH_PreferencesValueImpl*>(*value)->value_ = prefValue;
    return PREFERENCES_OK;
}

uint32_t OH_PreferencesImpl::PackData(OH_PreferencesPair **pairs, std::unordered_map<std::string,
    OHOS::NativePreferences::PreferencesValue> &res)
{
    uint32_t i = 0;
    for (auto &[key, value] : res) {
        (*pairs)[i].cid = PreferencesNdkStructId::PREFERENCES_OH_PAIR_CID;
        (*pairs)[i].maxIndex = res.size();
        (*pairs)[i].key = strdup(key.c_str());
        if ((*pairs)[i].key == nullptr) {
            LOG_ERROR("malloc key failed");
            return i;
        }
        OH_PreferencesValueImpl* valueImpl = new (std::nothrow) OH_PreferencesValueImpl();
        if (valueImpl == nullptr) {
            LOG_ERROR("malloc value impl failed");
            return i;
        }
        valueImpl->cid = PreferencesNdkStructId::PREFERENCES_OH_VALUE_CID;
        valueImpl->value_ = value;
        (*pairs)[i].value = reinterpret_cast<OH_PreferencesValue*>(valueImpl);
        i++;
    }
    return 0;
}

int OH_Preferences_GetAll(OH_Preferences *preference, OH_PreferencesPair **pairs, uint32_t *count)
{
    auto preferencesImpl = GetPreferencesImpl(preference);
    if (preferencesImpl == nullptr || pairs == nullptr || count == nullptr ||
        !NDKPreferencesUtils::PreferencesStructValidCheck(
            preference->cid, PreferencesNdkStructId::PREFERENCES_OH_PREFERENCES_CID)) {
        LOG_ERROR("preferences is null: preference not open yet: %{public}d, pairs is null: %{public}d, "
            "count is null: %{public}d, err: %{public}d", (preferencesImpl == nullptr), (pairs == nullptr),
            (count == nullptr), OH_Preferences_ErrCode::PREFERENCES_ERROR_INVALID_PARAM);
        return OH_Preferences_ErrCode::PREFERENCES_ERROR_INVALID_PARAM;
    }
    std::shared_ptr<OHOS::NativePreferences::Preferences> innerPreferences = preferencesImpl->GetNativePreferences();
    if (innerPreferences== nullptr) {
        LOG_ERROR("preference not open yet");
        return OH_Preferences_ErrCode::PREFERENCES_ERROR_INVALID_PARAM;
    }

    auto res = innerPreferences->GetAllDatas();
    if (res.empty()) {
        LOG_ERROR("get all data failed");
        return OH_Preferences_ErrCode::PREFERENCES_ERROR_KEY_NOT_FOUND;
    }

    *count = res.size();
    *pairs = (OH_PreferencesPair *)malloc(res.size() * sizeof(OH_PreferencesPair));
    if (*pairs == nullptr) {
        LOG_ERROR("malloc pairs failed");
        return OH_Preferences_ErrCode::PREFERENCES_ERROR_MALLOC;
    }

    uint32_t iCount = preferencesImpl->PackData(pairs, res);
    if (iCount != 0) {
        OH_PreferencesPair_Destroy(*pairs, iCount);
        *pairs = nullptr;
        LOG_ERROR("malloc pairs failed");
        return OH_Preferences_ErrCode::PREFERENCES_ERROR_MALLOC;
    }

    return OH_Preferences_ErrCode::PREFERENCES_OK;
}

bool OH_Preferences_HasKey(OH_Preferences *preference, const char *key)
{
    std::shared_ptr<OHOS::NativePreferences::Preferences> innerPreferences = GetNativePreferencesFromOH(preference);
    if (innerPreferences== nullptr || key == nullptr) {
        LOG_ERROR("has key failed, preference not open yet: %{public}d, key is null: %{public}d, "
            "err: %{public}d", (innerPreferences== nullptr), (key == nullptr),
            OH_Preferences_ErrCode::PREFERENCES_ERROR_INVALID_PARAM);
        return false;
    }
    std::string keyStr(key);
    return innerPreferences->HasKey(keyStr);
}

int OH_Preferences_Flush(OH_Preferences *preference)
{
    std::shared_ptr<OHOS::NativePreferences::Preferences> innerPreferences = GetNativePreferencesFromOH(preference);
    if (innerPreferences == nullptr) {
        LOG_ERROR("flush failed, preference not open yet: %{public}d, "
            "err: %{public}d", (innerPreferences== nullptr), OH_Preferences_ErrCode::PREFERENCES_ERROR_INVALID_PARAM);
        return OH_Preferences_ErrCode::PREFERENCES_ERROR_INVALID_PARAM;
    }

    int errCode = innerPreferences->FlushSync();
    if (errCode != OHOS::NativePreferences::E_OK) {
        LOG_ERROR("preference flush failed: %{public}d", errCode);
        return OHConvertor::NativeErrToNdk(errCode);
    }

    return OH_Preferences_ErrCode::PREFERENCES_OK;
}

int OH_Preferences_ClearCache(OH_Preferences *preference)
{
    std::shared_ptr<OHOS::NativePreferences::Preferences> innerPreferences = GetNativePreferencesFromOH(preference);
    if (innerPreferences == nullptr) {
        LOG_ERROR("clear cache failed, preference not open yet: %{public}d, "
            "err: %{public}d", (innerPreferences== nullptr), OH_Preferences_ErrCode::PREFERENCES_ERROR_INVALID_PARAM);
        return OH_Preferences_ErrCode::PREFERENCES_ERROR_INVALID_PARAM;
    }

    int errCode = innerPreferences->Clear();
    if (errCode != OHOS::NativePreferences::E_OK) {
        LOG_ERROR("preference clear cache failed: %{public}d", errCode);
        return OHConvertor::NativeErrToNdk(errCode);
    }

    return OH_Preferences_ErrCode::PREFERENCES_OK;
}

int OH_Preferences_GetInt(OH_Preferences *preference, const char *key, int *value)
{
    std::shared_ptr<OHOS::NativePreferences::Preferences> innerPreferences = GetNativePreferencesFromOH(preference);
    if (innerPreferences== nullptr || key == nullptr || value == nullptr) {
        LOG_ERROR("get int failed, preference not open yet: %{public}d, key is null: %{public}d, "
            "value is null: %{public}d, err: %{public}d", (innerPreferences== nullptr), (key == nullptr),
            (value == nullptr), OH_Preferences_ErrCode::PREFERENCES_ERROR_INVALID_PARAM);
        return OH_Preferences_ErrCode::PREFERENCES_ERROR_INVALID_PARAM;
    }

    auto res = innerPreferences->GetValue(key, OHOS::NativePreferences::PreferencesValue());
    if (res.first != OHOS::NativePreferences::E_OK) {
        LOG_ERROR("Get Int failed, %{public}d", res.first);
        return OHConvertor::NativeErrToNdk(res.first);
    }

    if (res.second.IsInt()) {
        *value = (int)(res.second);
    } else {
        LOG_ERROR("Get Int failed, value's type is not int");
        if (res.first == OHOS::NativePreferences::E_OK) {
            return OH_Preferences_ErrCode::PREFERENCES_ERROR_KEY_NOT_FOUND;
        }
    }

    return OHConvertor::NativeErrToNdk(res.first);
}

int OH_Preferences_GetString(OH_Preferences *preference, const char *key, char **value,
    uint32_t *valueLen)
{
    std::shared_ptr<OHOS::NativePreferences::Preferences> innerPreferences = GetNativePreferencesFromOH(preference);
    if (innerPreferences== nullptr || key == nullptr || value == nullptr || valueLen == nullptr) {
        LOG_ERROR("get str failed, preference not open yet: %{public}d, key is null: %{public}d, "
            "value is null: %{public}d, valueLen is null: %{public}d, err: %{public}d",
            (innerPreferences== nullptr), (key == nullptr), (value == nullptr), (valueLen == nullptr),
            OH_Preferences_ErrCode::PREFERENCES_ERROR_INVALID_PARAM);
        return OH_Preferences_ErrCode::PREFERENCES_ERROR_INVALID_PARAM;
    }

    auto res = innerPreferences->GetValue(key, OHOS::NativePreferences::PreferencesValue());
    if (res.first != OHOS::NativePreferences::E_OK) {
        LOG_ERROR("Get string failed, %{public}d", res.first);
        return OHConvertor::NativeErrToNdk(res.first);
    }

    if (res.second.IsString()) {
        std::string str = (std::string)(res.second);
        size_t strLen = str.size();
        if (strLen >= SIZE_MAX) {
            LOG_ERROR(" string length overlimit: %{public}zu", strLen);
            return OH_Preferences_ErrCode::PREFERENCES_ERROR_INVALID_PARAM;
        }
        void *ptr = malloc(strLen + 1);
        if (ptr == nullptr) {
            LOG_ERROR("malloc failed when get string, errno: %{public}d", errno);
            return OH_Preferences_ErrCode::PREFERENCES_ERROR_MALLOC;
        }
        int sysErr = memset_s(ptr, (strLen + 1), 0, (strLen + 1));
        if (sysErr != EOK) {
            LOG_ERROR("memset failed when get string, errCode: %{public}d", sysErr);
        }
        if (strLen > 0) {
            sysErr = memcpy_s(ptr, strLen, str.c_str(), strLen);
            if (sysErr != EOK) {
                LOG_ERROR("memcpy failed when get string, errCode: %{public}d", sysErr);
                free(ptr);
                return OH_Preferences_ErrCode::PREFERENCES_ERROR_MALLOC;
            }
        }
        *value = reinterpret_cast<char *>(ptr);
        *valueLen = strLen + 1;
    } else {
        LOG_ERROR("Get string failed, value's type is not string, err: %{public}d", res.first);
        if (res.first == OHOS::NativePreferences::E_OK) {
            return OH_Preferences_ErrCode::PREFERENCES_ERROR_KEY_NOT_FOUND;
        }
    }

    return OHConvertor::NativeErrToNdk(res.first);
}

void OH_Preferences_FreeString(char *string)
{
    free(string);
}

int OH_Preferences_GetBool(OH_Preferences *preference, const char *key, bool *value)
{
    std::shared_ptr<OHOS::NativePreferences::Preferences> innerPreferences = GetNativePreferencesFromOH(preference);
    if (innerPreferences== nullptr || key == nullptr || value == nullptr) {
        LOG_ERROR("get bool failed, preference not open yet: %{public}d, key is null: %{public}d, "
            "value is null: %{public}d, err: %{public}d", (innerPreferences== nullptr), (key == nullptr),
            (value == nullptr), OH_Preferences_ErrCode::PREFERENCES_ERROR_INVALID_PARAM);
        return OH_Preferences_ErrCode::PREFERENCES_ERROR_INVALID_PARAM;
    }

    auto res = innerPreferences->GetValue(key, OHOS::NativePreferences::PreferencesValue());
    if (res.first != OHOS::NativePreferences::E_OK) {
        LOG_ERROR("Get bool failed, %{public}d", res.first);
        return OHConvertor::NativeErrToNdk(res.first);
    }

    if (res.second.IsBool()) {
        *value = (bool)(res.second);
    } else {
        LOG_ERROR("Get bool failed, value's type is not bool, err: %{public}d", res.first);
        if (res.first == OHOS::NativePreferences::E_OK) {
            return OH_Preferences_ErrCode::PREFERENCES_ERROR_KEY_NOT_FOUND;
        }
    }

    return OHConvertor::NativeErrToNdk(res.first);
}

int OH_Preferences_SetInt(OH_Preferences *preference, const char *key, int value)
{
    std::shared_ptr<OHOS::NativePreferences::Preferences> innerPreferences = GetNativePreferencesFromOH(preference);
    if (innerPreferences== nullptr || key == nullptr) {
        LOG_ERROR("set int failed, preference not open yet: %{public}d, key is null: %{public}d, err: %{public}d",
            (innerPreferences== nullptr), (key == nullptr), OH_Preferences_ErrCode::PREFERENCES_ERROR_INVALID_PARAM);
        return OH_Preferences_ErrCode::PREFERENCES_ERROR_INVALID_PARAM;
    }

    int errCode = innerPreferences->PutInt(key, value);
    if (errCode != OHOS::NativePreferences::E_OK) {
        LOG_ERROR("preference put int failed, err: %{public}d", errCode);
    }
    return OHConvertor::NativeErrToNdk(errCode);
}

int OH_Preferences_SetBool(OH_Preferences *preference, const char *key, bool value)
{
    std::shared_ptr<OHOS::NativePreferences::Preferences> innerPreferences = GetNativePreferencesFromOH(preference);
    if (innerPreferences== nullptr || key == nullptr) {
        LOG_ERROR("set bool failed, preference not open yet: %{public}d, key is null: %{public}d, err: %{public}d",
            (innerPreferences== nullptr), (key == nullptr), OH_Preferences_ErrCode::PREFERENCES_ERROR_INVALID_PARAM);
        return OH_Preferences_ErrCode::PREFERENCES_ERROR_INVALID_PARAM;
    }

    int errCode = innerPreferences->PutBool(key, value);
    if (errCode != OHOS::NativePreferences::E_OK) {
        LOG_ERROR("preference put bool failed, err: %{public}d", errCode);
    }
    return OHConvertor::NativeErrToNdk(errCode);
}

int OH_Preferences_SetString(OH_Preferences *preference, const char *key, const char *value)
{
    std::shared_ptr<OHOS::NativePreferences::Preferences> innerPreferences = GetNativePreferencesFromOH(preference);
    if (innerPreferences== nullptr || key == nullptr || value == nullptr) {
        LOG_ERROR("set str failed, preference not open yet: %{public}d, key is null: %{public}d, "
            "value is null: %{public}d, err: %{public}d", (innerPreferences== nullptr), (key == nullptr),
            (value == nullptr), OH_Preferences_ErrCode::PREFERENCES_ERROR_INVALID_PARAM);
        return OH_Preferences_ErrCode::PREFERENCES_ERROR_INVALID_PARAM;
    }

    int errCode = innerPreferences->PutString(key, value);
    if (errCode != OHOS::NativePreferences::E_OK) {
        LOG_ERROR("preference put string failed, err: %{public}d", errCode);
    }
    return OHConvertor::NativeErrToNdk(errCode);
}

int OH_Preferences_Delete(OH_Preferences *preference, const char *key)
{
    std::shared_ptr<OHOS::NativePreferences::Preferences> innerPreferences = GetNativePreferencesFromOH(preference);
    if (innerPreferences== nullptr || key == nullptr) {
        LOG_ERROR("delete failed, preference not open yet: %{public}d, key is null: %{public}d, err: %{public}d",
            (innerPreferences== nullptr), (key == nullptr), OH_Preferences_ErrCode::PREFERENCES_ERROR_INVALID_PARAM);
        return OH_Preferences_ErrCode::PREFERENCES_ERROR_INVALID_PARAM;
    }

    int errCode = innerPreferences->Delete(key);
    if (errCode != OHOS::NativePreferences::E_OK) {
        LOG_ERROR("preference delete value failed, err: %{public}d", errCode);
    }
    return OHConvertor::NativeErrToNdk(errCode);
}

int OH_Preferences_RegisterDataObserver(OH_Preferences *preference, void *context,
    OH_PreferencesDataObserver observer, const char *keys[], uint32_t keyCount)
{
    auto preferencesImpl = GetPreferencesImpl(preference);
    if (preferencesImpl == nullptr || observer == nullptr || keys == nullptr) {
        LOG_ERROR("register failed, sp is null ? %{public}d, obs is null ? %{public}d, "
            "keys is null: %{public}d, err: %{public}d", (preferencesImpl == nullptr), (observer == nullptr),
            (keys == nullptr), OH_Preferences_ErrCode::PREFERENCES_ERROR_INVALID_PARAM);
        return OH_Preferences_ErrCode::PREFERENCES_ERROR_INVALID_PARAM;
    }

    std::vector<std::string> keysVec;
    for (uint32_t i = 0; i < keyCount; i++) {
        keysVec.push_back(keys[i]);
    }
 
    return OHConvertor::NativeErrToNdk(preferencesImpl->RegisterDataObserver(observer, context, keysVec));
}

int OH_Preferences_RegisterMultiProcessDataObserver(OH_Preferences *preference, void *context,
    OH_PreferencesDataObserver observer)
{
    auto preferencesImpl = GetPreferencesImpl(preference);
    if (preferencesImpl == nullptr || observer == nullptr) {
        LOG_ERROR("register failed, sp is null ? %{public}d, obs is null ? %{public}d, err: %{public}d",
            (preferencesImpl == nullptr), (observer == nullptr),
            OH_Preferences_ErrCode::PREFERENCES_ERROR_INVALID_PARAM);
        return OH_Preferences_ErrCode::PREFERENCES_ERROR_INVALID_PARAM;
    }

    return OHConvertor::NativeErrToNdk(preferencesImpl->RegisterMultiProcessDataObserver(observer, context));
}

int OH_Preferences_UnregisterDataObserver(OH_Preferences *preference, void *context,
    OH_PreferencesDataObserver observer, const char *keys[], uint32_t keyCount)
{
    auto preferencesImpl = GetPreferencesImpl(preference);
    if (preferencesImpl == nullptr || observer == nullptr || keys == nullptr) {
        LOG_ERROR("unregister failed, sp is null ? %{public}d, obs is null ? %{public}d, "
            "keys is null: %{public}d, err: %{public}d", (preferencesImpl == nullptr), (observer == nullptr),
            (keys == nullptr), OH_Preferences_ErrCode::PREFERENCES_ERROR_INVALID_PARAM);
        return OH_Preferences_ErrCode::PREFERENCES_ERROR_INVALID_PARAM;
    }
    std::vector<std::string> keysVec;
    for (uint32_t i = 0; i < keyCount; i++) {
        keysVec.push_back(keys[i]);
    }
    return OHConvertor::NativeErrToNdk(preferencesImpl->UnregisterDataObserver(observer, context, keysVec));
}

int OH_Preferences_UnregisterMultiProcessDataObserver(OH_Preferences *preference, void *context,
    OH_PreferencesDataObserver observer)
{
    auto preferencesImpl = GetPreferencesImpl(preference);
    if (preferencesImpl == nullptr || observer == nullptr) {
        LOG_ERROR("unregister failed, sp is null ? %{public}d, obs is null ? %{public}d, err: %{public}d",
            (preferencesImpl == nullptr), (observer == nullptr),
            OH_Preferences_ErrCode::PREFERENCES_ERROR_INVALID_PARAM);
        return OH_Preferences_ErrCode::PREFERENCES_ERROR_INVALID_PARAM;
    }
    return OHConvertor::NativeErrToNdk(preferencesImpl->UnregisterMultiProcessDataObserver(observer, context));
}

int OH_Preferences_IsStorageTypeSupported(Preferences_StorageType type, bool *isSupported)
{
    if (type < Preferences_StorageType::PREFERENCES_STORAGE_XML ||
        type > Preferences_StorageType::PREFERENCES_STORAGE_GSKV || isSupported == nullptr) {
        LOG_ERROR("param check failed, type: %{public}d, isSupported is null: %{public}d", static_cast<int>(type),
            isSupported == nullptr);
        return OH_Preferences_ErrCode::PREFERENCES_ERROR_INVALID_PARAM;
    }

    *isSupported = OHOS::NativePreferences::PreferencesHelper::
        IsStorageTypeSupported(OHConvertor::NdkStorageTypeToNative(type));
    if (!*isSupported) {
        LOG_WARN("current type not supported on this platform");
    }
    return OH_Preferences_ErrCode::PREFERENCES_OK;
}

int OH_PreferencesImpl::RegisterDataObserver(
    OH_PreferencesDataObserver observer, void *context, const std::vector<std::string> &keys)
{
    std::unique_lock<std::shared_mutex> writeLock(obsMutex_);

    auto ndkObserver = std::make_shared<NDKPreferencesObserver>(observer, context);
    int errCode = preferences_->RegisterDataObserver(ndkObserver, keys);
    if (errCode != OHOS::NativePreferences::E_OK) {
        LOG_ERROR("register failed, err: %{public}d", errCode);
    } else {
        dataObservers_.emplace_back(std::make_pair(std::move(ndkObserver), context));
    }
    return OHConvertor::NativeErrToNdk(errCode);
}

int OH_PreferencesImpl::RegisterMultiProcessDataObserver(OH_PreferencesDataObserver observer, void *context)
{
    std::unique_lock<std::shared_mutex> writeLock(obsMutex_);

    auto ndkObserver = std::make_shared<NDKPreferencesObserver>(observer, context);
    int errCode = preferences_->RegisterObserver(ndkObserver, RegisterMode::MULTI_PRECESS_CHANGE);
    if (errCode != OHOS::NativePreferences::E_OK) {
        LOG_ERROR("register failed, err: %{public}d", errCode);
    }
    return OHConvertor::NativeErrToNdk(errCode);
}

NDKPreferencesObserver::NDKPreferencesObserver(OH_PreferencesDataObserver observer, void *context)
    : dataObserver_(observer), context_(context) {}

inline void FreePairValue(OH_PreferencesPair *pairs, size_t count)
{
    for (size_t i = 0; i < count; i++) {
        delete pairs[i].value;
    }
}

void NDKPreferencesObserver::OnChange(const std::map<std::string, OHOS::NativePreferences::PreferencesValue> &records)
{
    if (dataObserver_ == nullptr) {
        LOG_ERROR("failed to trigger change, data observer is null");
        return;
    }
    auto count = records.size();
    if (count == 0) {
        return;
    }
    
    std::vector<std::string> keys;
    keys.reserve(count);
    for (const auto &[key, value] : records) {
        keys.push_back(key);
    }
    
    OH_PreferencesPair *pairs = new (std::nothrow) OH_PreferencesPair[count];
    if (pairs == nullptr) {
        LOG_ERROR("malloc pairs failed when on change, count: %{public}d, errno:%{public}d", static_cast<int>(count),
            errno);
        return;
    }
    int i = 0;
    for (const auto &[key, value] : records) {
        OH_PreferencesValueImpl *valueImpl = new (std::nothrow) OH_PreferencesValueImpl();
        if (valueImpl == nullptr) {
            LOG_ERROR("new value object failed");
            FreePairValue(pairs, i);
            delete []pairs;
            return;
        }
        valueImpl->cid = PreferencesNdkStructId::PREFERENCES_OH_VALUE_CID;
        valueImpl->value_ = value;
        pairs[i] = OH_PreferencesPair { PreferencesNdkStructId::PREFERENCES_OH_PAIR_CID, keys[i].c_str(),
            static_cast<OH_PreferencesValue *>(valueImpl), count};
        i++;
    }
    (dataObserver_)(context_, pairs, count);
    FreePairValue(pairs, count);
    delete []pairs;
}

void NDKPreferencesObserver::OnChange(const std::string &key)
{
}

int OH_PreferencesImpl::UnregisterDataObserver(OH_PreferencesDataObserver observer, void *context,
    const std::vector<std::string> &keys)
{
    std::unique_lock<std::shared_mutex> writeLock(obsMutex_);
    if (dataObservers_.empty()) {
        return OH_Preferences_ErrCode::PREFERENCES_OK;
    }
    for (int i = static_cast<int>(dataObservers_.size()) - 1; i >= 0; i--) {
        if (!dataObservers_[i].first->ObserverCompare(observer) || dataObservers_[i].second != context) {
            continue;
        }

        int errCode = preferences_->UnRegisterDataObserver(dataObservers_[i].first, keys);
        if (errCode != OHOS::NativePreferences::E_OK) {
            LOG_ERROR("un register observer failed, err: %{public}d", errCode);
            return OHConvertor::NativeErrToNdk(errCode);
        }
        if (keys.empty()) {
            dataObservers_[i] = { nullptr, nullptr };
            dataObservers_.erase(dataObservers_.begin() + i);
        }
    }
    return OH_Preferences_ErrCode::PREFERENCES_OK;
}

int OH_PreferencesImpl::UnregisterMultiProcessDataObserver(OH_PreferencesDataObserver observer, void *context)
{
    auto ndkObserver = std::make_shared<NDKPreferencesObserver>(observer, context);
    int errCode = preferences_->UnRegisterObserver(ndkObserver, RegisterMode::MULTI_PRECESS_CHANGE);
    if (errCode != OHOS::NativePreferences::E_OK) {
        LOG_ERROR("un register observer failed, err: %{public}d", errCode);
        return OHConvertor::NativeErrToNdk(errCode);
    }
    return OH_Preferences_ErrCode::PREFERENCES_OK;
}

bool NDKPreferencesObserver::ObserverCompare(OH_PreferencesDataObserver other)
{
    if (other == nullptr) {
        return false;
    }
    return  other == dataObserver_;
}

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
#include <cctype>
#include <cerrno>
#include <climits>
#include <cmath>
#include <list>

#include "napi_async_call.h"
#include "preferences_error.h"
#include "preferences.h"
#include "preferences_errno.h"
#include "preferences_value.h"

using namespace OHOS::NativePreferences;

namespace OHOS {
namespace PreferencesJsKit {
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

static __thread napi_ref constructor_;

PreferencesProxy::PreferencesProxy()
    : env_(nullptr), uvQueue_(nullptr)
{
}

PreferencesProxy::~PreferencesProxy()
{
    UnRegisteredAllObservers(RegisterMode::LOCAL_CHANGE);
    UnRegisteredAllObservers(RegisterMode::MULTI_PRECESS_CHANGE);
    UnRegisteredAllObservers(RegisterMode::DATA_CHANGE);
    SetInstance(nullptr);
}

void PreferencesProxy::Destructor(napi_env env, void *nativeObject, void *finalize_hint)
{
    PreferencesProxy *obj = static_cast<PreferencesProxy *>(nativeObject);
    delete obj;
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
        DECLARE_NAPI_FUNCTION("off", UnRegisterObserver),
    };

    napi_value cons = nullptr;
    napi_define_class(env, "Preferences", NAPI_AUTO_LENGTH, New, nullptr,
        sizeof(descriptors) / sizeof(napi_property_descriptor), descriptors, &cons);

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
    obj->env_ = env;
    obj->uvQueue_ = std::make_shared<UvQueue>(env);
    status = napi_wrap(env, *instance, obj, PreferencesProxy::Destructor, nullptr, nullptr);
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
    int32_t rc = JSUtils::Convert2NativeValue(env, arg, context->key);
    PRE_CHECK_RETURN_ERR_SET(rc == napi_ok, std::make_shared<ParamTypeError>("The key must be string."));
    PRE_CHECK_RETURN_ERR_SET(context->key.length() <= MAX_KEY_LENGTH,
        std::make_shared<ParamTypeError>("The key must be less than 1024 bytes."));
    return OK;
}

int ParseDefValue(const napi_env env, const napi_value jsVal, std::shared_ptr<PreferencesAsyncContext> context)
{
    int32_t rc = JSUtils::Convert2NativeValue(env, jsVal, context->defValue.value_);
    if (rc == EXCEED_MAX_LENGTH) {
        PRE_CHECK_RETURN_ERR_SET(rc == napi_ok,
            std::make_shared<ParamTypeError>("The type of value must be less then 16 * 1024 * 1024 btyes."));
    }
    PRE_CHECK_RETURN_ERR_SET(rc == napi_ok, std::make_shared<ParamTypeError>("The type of value must be ValueType."));
    return OK;
}

bool IsPureDigits(const std::string& str)
{
    return std::all_of(str.begin(), str.end(), ::isdigit);
}

int GetAllExecute(napi_env env, std::shared_ptr<PreferencesAsyncContext> context, napi_value &result)
{
    std::vector<napi_property_descriptor> descriptors;
    descriptors.reserve(context->allElements.size());
    bool containsPureDigits = false;
    for (const auto &[key, value] : context->allElements) {
        if (!containsPureDigits) {
            if (IsPureDigits(key)) {
                containsPureDigits = true;
            }
        }
        descriptors.push_back(napi_property_descriptor(
            DECLARE_NAPI_DEFAULT_PROPERTY(key.c_str(), JSUtils::Convert2JSValue(env, value.value_))));
    }
    if (containsPureDigits) {
        napi_create_object(env, &result);
        napi_define_properties(env, result, descriptors.size(), descriptors.data());
    } else {
        napi_create_object_with_properties(env, &result, descriptors.size(), descriptors.data());
    }
    return OK;
}

std::pair<PreferencesProxy *, std::weak_ptr<Preferences>> PreferencesProxy::GetSelfInstance(
    napi_env env, napi_value self)
{
    void *boundObj = nullptr;
    napi_unwrap(env, self, &boundObj);
    if (boundObj != nullptr) {
        PreferencesProxy *obj = reinterpret_cast<PreferencesProxy *>(boundObj);
        return { obj, obj->GetInstance() };
    }
    return { nullptr, std::weak_ptr<Preferences>() };
}

napi_value PreferencesProxy::GetAll(napi_env env, napi_callback_info info)
{
    auto context = std::make_shared<PreferencesAsyncContext>();
    auto input = [context](napi_env env, size_t argc, napi_value *argv, napi_value self) {
        PRE_CHECK_RETURN_VOID_SET(argc == 0, std::make_shared<ParamNumError>("0 or 1"));
        std::tie(context->boundObj, context->instance_) = GetSelfInstance(env, self);
        PRE_CHECK_RETURN_VOID_SET(context->boundObj != nullptr && context->instance_.lock() != nullptr,
            std::make_shared<InnerError>("Failed to unwrap when getting all."));
    };
    auto exec = [context]() -> int {
        auto instance = context->instance_.lock();
        if (instance == nullptr) {
            LOG_ERROR("Failed to get instance when GetAll, The instance is nullptr.");
            return E_INNER_ERROR;
        }
        context->allElements = instance->GetAllDatas();
        return OK;
    };
    auto output = [context](napi_env env, napi_value &result) {
        GetAllExecute(env, context, result);
    };
    context->SetAction(env, info, input, exec, output);

    PRE_CHECK_RETURN_NULL(context->error == nullptr || context->error->GetCode() == OK);
    return AsyncCall::Call(env, context, "PreferencesGetAll");
}

napi_value PreferencesProxy::GetValue(napi_env env, napi_callback_info info)
{
    auto context = std::make_shared<PreferencesAsyncContext>();
    auto input = [context](napi_env env, size_t argc, napi_value *argv, napi_value self) {
        PRE_CHECK_RETURN_VOID_SET(argc == 2, std::make_shared<ParamNumError>("2 or 3"));
        PRE_CHECK_RETURN_VOID(ParseKey(env, argv[0], context) == OK);
        napi_create_reference(env, argv[1], 1, &context->inputValueRef);
        std::tie(context->boundObj, context->instance_) = GetSelfInstance(env, self);
        PRE_CHECK_RETURN_VOID_SET(context->boundObj != nullptr && context->instance_.lock() != nullptr,
            std::make_shared<InnerError>("Failed to unwrap when getting value."));
    };
    auto exec = [context]() -> int {
        auto instance = context->instance_.lock();
        if (instance == nullptr) {
            LOG_ERROR("Failed to get instance when GetValue, The instance is nullptr.");
            return E_INNER_ERROR;
        }
        context->hasKey = instance->HasKey(context->key);
        context->defValue = instance->Get(context->key, context->defValue);
        return OK;
    };
    auto output = [context](napi_env env, napi_value &result) {
        if (!context->hasKey) {
            napi_get_reference_value(env, context->inputValueRef, &result);
        } else {
            result = JSUtils::Convert2JSValue(env, context->defValue.value_);
        }
        napi_delete_reference(env, context->inputValueRef);
        PRE_CHECK_RETURN_VOID_SET(result != nullptr,
            std::make_shared<InnerError>("Failed to delete reference when getting value."));
    };
    context->SetAction(env, info, input, exec, output);

    PRE_CHECK_RETURN_NULL(context->error == nullptr || context->error->GetCode() == OK);
    return AsyncCall::Call(env, context, "PreferencesGetValue");
}

napi_value PreferencesProxy::SetValue(napi_env env, napi_callback_info info)
{
    auto context = std::make_shared<PreferencesAsyncContext>();
    auto input = [context](napi_env env, size_t argc, napi_value *argv, napi_value self) {
        PRE_CHECK_RETURN_VOID_SET(argc == 2, std::make_shared<ParamNumError>("2 or 3"));
        PRE_CHECK_RETURN_VOID(ParseKey(env, argv[0], context) == OK);
        PRE_CHECK_RETURN_VOID(ParseDefValue(env, argv[1], context) == OK);
        std::tie(context->boundObj, context->instance_) = GetSelfInstance(env, self);
        PRE_CHECK_RETURN_VOID_SET(context->boundObj != nullptr && context->instance_.lock() != nullptr,
            std::make_shared<InnerError>("Failed to unwrap when setting value."));
    };
    auto exec = [context]() -> int {
        auto instance = context->instance_.lock();
        if (instance == nullptr) {
            LOG_ERROR("Failed to get instance when SetValue, The instance is nullptr.");
            return E_INNER_ERROR;
        }
        return instance->Put(context->key, context->defValue);
    };
    auto output = [context](napi_env env, napi_value &result) {
        napi_status status = napi_get_undefined(env, &result);
        PRE_CHECK_RETURN_VOID_SET(status == napi_ok,
            std::make_shared<InnerError>("Failed to get undefined when setting value."));
    };
    context->SetAction(env, info, input, exec, output);

    PRE_CHECK_RETURN_NULL(context->error == nullptr || context->error->GetCode() == OK);
    return AsyncCall::Call(env, context, "PreferencesSetValue");
}

napi_value PreferencesProxy::Delete(napi_env env, napi_callback_info info)
{
    auto context = std::make_shared<PreferencesAsyncContext>();
    auto input = [context](napi_env env, size_t argc, napi_value *argv, napi_value self) {
        PRE_CHECK_RETURN_VOID_SET(argc == 1, std::make_shared<ParamNumError>("1 or 2"));
        PRE_CHECK_RETURN_VOID(ParseKey(env, argv[0], context) == OK);
        std::tie(context->boundObj, context->instance_) = GetSelfInstance(env, self);
        PRE_CHECK_RETURN_VOID_SET(context->boundObj != nullptr && context->instance_.lock() != nullptr,
            std::make_shared<InnerError>("Failed to unwrap when deleting value."));
    };
    auto exec = [context]() -> int {
        auto instance = context->instance_.lock();
        if (instance != nullptr) {
            return instance->Delete(context->key);
        }
        LOG_ERROR("Failed to get instance when Delete, The instance is nullptr.");
        return E_INNER_ERROR;
    };
    auto output = [context](napi_env env, napi_value &result) {
        napi_status status = napi_get_undefined(env, &result);
        PRE_CHECK_RETURN_VOID_SET(status == napi_ok,
            std::make_shared<InnerError>("Failed to get undefined when deleting value."));
    };
    context->SetAction(env, info, input, exec, output);

    PRE_CHECK_RETURN_NULL(context->error == nullptr || context->error->GetCode() == OK);
    return AsyncCall::Call(env, context, "PreferencesDelete");
}

napi_value PreferencesProxy::HasKey(napi_env env, napi_callback_info info)
{
    auto context = std::make_shared<PreferencesAsyncContext>();
    auto input = [context](napi_env env, size_t argc, napi_value *argv, napi_value self) {
        PRE_CHECK_RETURN_VOID_SET(argc == 1, std::make_shared<ParamNumError>("1 or 2"));
        PRE_CHECK_RETURN_VOID(ParseKey(env, argv[0], context) == OK);
        std::tie(context->boundObj, context->instance_) = GetSelfInstance(env, self);
        PRE_CHECK_RETURN_VOID_SET(context->boundObj != nullptr && context->instance_.lock() != nullptr,
            std::make_shared<InnerError>("Failed to unwrap when having key."));
    };
    auto exec = [context]() -> int {
        auto instance = context->instance_.lock();
        if (instance == nullptr) {
            LOG_ERROR("Failed to get instance when HasKey, The instance is nullptr.");
            return E_INNER_ERROR;
        }
        context->hasKey = instance->HasKey(context->key);
        return OK;
    };
    auto output = [context](napi_env env, napi_value &result) {
        napi_status status = napi_get_boolean(env, context->hasKey, &result);
        PRE_CHECK_RETURN_VOID_SET(status == napi_ok,
            std::make_shared<InnerError>("Failed to get boolean when having key."));
    };
    context->SetAction(env, info, input, exec, output);

    PRE_CHECK_RETURN_NULL(context->error == nullptr || context->error->GetCode() == OK);
    return AsyncCall::Call(env, context, "PreferencesHasKey");
}

napi_value PreferencesProxy::Flush(napi_env env, napi_callback_info info)
{
    auto context = std::make_shared<PreferencesAsyncContext>();
    auto input = [context](napi_env env, size_t argc, napi_value *argv, napi_value self) {
        PRE_CHECK_RETURN_VOID_SET(argc == 0, std::make_shared<ParamNumError>("0 or 1"));
        std::tie(context->boundObj, context->instance_) = GetSelfInstance(env, self);
        PRE_CHECK_RETURN_VOID_SET(context->boundObj != nullptr && context->instance_.lock() != nullptr,
            std::make_shared<InnerError>("Failed to unwrap when flushing."));
    };
    auto exec = [context]() -> int {
        auto instance = context->instance_.lock();
        if (instance == nullptr) {
            LOG_ERROR("Failed to get instance when Flush, The instance is nullptr.");
            return E_INNER_ERROR;
        }
        return instance->FlushSync();
    };
    auto output = [context](napi_env env, napi_value &result) {
        napi_status status = napi_get_undefined(env, &result);
        PRE_CHECK_RETURN_VOID_SET(status == napi_ok,
            std::make_shared<InnerError>("Failed to get undefined when flushing."));
    };
    context->SetAction(env, info, input, exec, output);

    PRE_CHECK_RETURN_NULL(context->error == nullptr || context->error->GetCode() == OK);
    return AsyncCall::Call(env, context, "PreferencesFlush");
}

napi_value PreferencesProxy::Clear(napi_env env, napi_callback_info info)
{
    auto context = std::make_shared<PreferencesAsyncContext>();
    auto input = [context](napi_env env, size_t argc, napi_value *argv, napi_value self) {
        PRE_CHECK_RETURN_VOID_SET(argc == 0, std::make_shared<ParamNumError>("0 or 1"));
        std::tie(context->boundObj, context->instance_) = GetSelfInstance(env, self);
        PRE_CHECK_RETURN_VOID_SET(context->boundObj != nullptr && context->instance_.lock() != nullptr,
            std::make_shared<InnerError>("Failed to unwrap unwrap when clearing."));
    };
    auto exec = [context]() -> int {
        auto instance = context->instance_.lock();
        if (instance != nullptr) {
            return instance->Clear();
        }
        LOG_ERROR("Failed to get instance when Clear, The instance is nullptr.");
        return E_INNER_ERROR;
    };
    auto output = [context](napi_env env, napi_value &result) {
        napi_status status = napi_get_undefined(env, &result);
        PRE_CHECK_RETURN_VOID_SET(status == napi_ok,
            std::make_shared<InnerError>("Failed to get undefined when clearing."));
    };
    context->SetAction(env, info, input, exec, output);

    PRE_CHECK_RETURN_NULL(context->error == nullptr || context->error->GetCode() == OK);
    return AsyncCall::Call(env, context, "PreferencesClear");
}

napi_value PreferencesProxy::RegisterObserver(napi_env env, napi_callback_info info)
{
    napi_value thiz = nullptr;
    size_t argc = 3; // 3 is specifies the length of the provided argc array
    napi_value args[3] = { 0 }; // 3 is the max args length

    NAPI_CALL(env, napi_get_cb_info(env, info, &argc, args, &thiz, nullptr));
    // This interface must have 2 or 3 parameters.
    PRE_NAPI_ASSERT(env, argc == 2 || argc == 3, std::make_shared<ParamNumError>("2 or 3"));
    napi_valuetype type;
    NAPI_CALL(env, napi_typeof(env, args[0], &type));
    PRE_NAPI_ASSERT(env, type == napi_string,
        std::make_shared<ParamTypeError>("The registerMode must be string."));
    std::string registerMode;
    JSUtils::Convert2NativeValue(env, args[0], registerMode);
    PRE_NAPI_ASSERT(env, registerMode == STR_CHANGE || registerMode == STR_MULTI_PRECESS_CHANGE
        || registerMode == STR_DATA_CHANGE, std::make_shared<ParamTypeError>(
        "The registerMode must be 'change' or 'multiProcessChange' or 'dataChange'."));

    if (registerMode == STR_DATA_CHANGE) {
        return RegisterDataObserver(env, argc, args, thiz);
    }

    // This interface must have 2 parameters.
    PRE_NAPI_ASSERT(env, argc == 2, std::make_shared<ParamNumError>("2"));
    NAPI_CALL(env, napi_typeof(env, args[1], &type));
    PRE_NAPI_ASSERT(env, type == napi_function, std::make_shared<ParamTypeError>("The callback must be function."));

    auto [obj, instance] = GetSelfInstance(env, thiz);
    PRE_NAPI_ASSERT(env, obj != nullptr && instance.lock() != nullptr,
        std::make_shared<InnerError>("Failed to unwrap when register callback"));
    int errCode = obj->RegisteredObserver(args[1], ConvertToRegisterMode(registerMode));
    PRE_NAPI_ASSERT(env, errCode == OK, std::make_shared<InnerError>(errCode));

    return nullptr;
}

napi_value PreferencesProxy::UnRegisterObserver(napi_env env, napi_callback_info info)
{
    napi_value thiz = nullptr;
    size_t argc = 3; // 3 is specifies the length of the provided argc array
    napi_value args[3] = { 0 }; // 3 is the max args length

    NAPI_CALL(env, napi_get_cb_info(env, info, &argc, args, &thiz, nullptr));
    PRE_NAPI_ASSERT(env, argc > 0, std::make_shared<ParamNumError>("more than 1"));

    napi_valuetype type;
    NAPI_CALL(env, napi_typeof(env, args[0], &type));
    PRE_NAPI_ASSERT(env, type == napi_string,
        std::make_shared<ParamTypeError>("The registerMode must be string."));

    std::string registerMode;
    JSUtils::Convert2NativeValue(env, args[0], registerMode);
    PRE_NAPI_ASSERT(env, registerMode == STR_CHANGE || registerMode == STR_MULTI_PRECESS_CHANGE
        || registerMode == STR_DATA_CHANGE, std::make_shared<ParamTypeError>(
        "The unRegisterMode must be 'change' or 'multiProcessChange' or 'dataChange'."));

    if (registerMode == STR_DATA_CHANGE) {
        return UnRegisterDataObserver(env, argc, args, thiz);
    }

    // This interface must less than 2 parameters.
    PRE_NAPI_ASSERT(env, argc <= 2, std::make_shared<ParamNumError>("1 or 2"));
    // when there are 2 parameters, function needs to be parsed.
    if (argc == 2) {
        NAPI_CALL(env, napi_typeof(env, args[1], &type));
        PRE_NAPI_ASSERT(env, type == napi_function || type == napi_undefined || type == napi_null,
            std::make_shared<ParamTypeError>("The callback must be function."));
    }

    auto [obj, instance] = GetSelfInstance(env, thiz);
    PRE_NAPI_ASSERT(env, obj != nullptr && instance.lock() != nullptr,
        std::make_shared<InnerError>("Failed to unwrap when register callback"));
    int errCode;
    if (type == napi_function) {
        errCode = obj->UnRegisteredObserver(args[1], ConvertToRegisterMode(registerMode));
    } else {
        LOG_INFO("SubEvent op=off_all kit=ArkData event=%{public}s", registerMode.c_str());
        errCode = obj->UnRegisteredAllObservers(ConvertToRegisterMode(registerMode));
    }
    PRE_NAPI_ASSERT(env, errCode == OK, std::make_shared<InnerError>(errCode));
    return nullptr;
}

bool PreferencesProxy::HasRegisteredObserver(napi_value callback, RegisterMode mode)
{
    auto &observers = (mode == RegisterMode::LOCAL_CHANGE) ? localObservers_ :
        (mode == RegisterMode::MULTI_PRECESS_CHANGE) ? multiProcessObservers_ : dataObservers_;
    for (auto &it : observers) {
        if (JSUtils::Equals(env_, callback, it->GetCallback())) {
            LOG_DEBUG("The observer has already subscribed.");
            return true;
        }
    }
    return false;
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

int PreferencesProxy::RegisteredObserver(napi_value callback, RegisterMode mode)
{
    std::lock_guard<std::mutex> lck(listMutex_);
    auto &observers = (mode == RegisterMode::LOCAL_CHANGE) ? localObservers_ : multiProcessObservers_;
    if (!HasRegisteredObserver(callback, mode)) {
        auto observer = std::make_shared<JSPreferencesObserver>(uvQueue_, callback);
        auto instance = GetInstance();
        if (instance == nullptr) {
            LOG_ERROR("The observer subscribed failed.");
            return E_INNER_ERROR;
        }
        int errCode = instance->RegisterObserver(observer, mode);
        if (errCode != E_OK) {
            return errCode;
        }
        observers.push_back(observer);
    }
    LOG_DEBUG("The observer subscribed success.");
    return E_OK;
}

int PreferencesProxy::UnRegisteredObserver(napi_value callback, RegisterMode mode)
{
    std::lock_guard<std::mutex> lck(listMutex_);
    auto &observers = (mode == RegisterMode::LOCAL_CHANGE) ? localObservers_ : multiProcessObservers_;
    auto instance = GetInstance();
    if (instance == nullptr) {
        LOG_ERROR("The observer unsubscribed failed.");
        return E_INNER_ERROR;
    }
    auto it = observers.begin();
    while (it != observers.end()) {
        if (JSUtils::Equals(env_, callback, (*it)->GetCallback())) {
            int errCode = instance->UnRegisterObserver(*it, mode);
            if (errCode != E_OK) {
                return errCode;
            }
            (*it)->ClearCallback();
            it = observers.erase(it);
            LOG_DEBUG("The observer unsubscribed success.");
            break; // specified observer is current iterator
        }
        ++it;
    }
    return E_OK;
}

int PreferencesProxy::UnRegisteredAllObservers(RegisterMode mode, const std::vector<std::string> &keys)
{
    if (mode == RegisterMode::DATA_CHANGE) {
        return UnRegisteredDataObserver(keys, nullptr);
    }
    std::lock_guard<std::mutex> lck(listMutex_);
    auto &observers = (mode == RegisterMode::LOCAL_CHANGE) ? localObservers_ : multiProcessObservers_;
    bool hasFailed = false;
    int errCode = E_OK;
    auto instance = GetInstance();
    if (instance == nullptr) {
        LOG_ERROR("All observer unsubscribed failed.");
        return E_INNER_ERROR;
    }
    for (auto &observer : observers) {
        errCode = instance->UnRegisterObserver(observer, mode);
        if (errCode != E_OK) {
            hasFailed = true;
            LOG_ERROR("The observer unsubscribed has failed, errCode %{public}d.", errCode);
        }
        observer->ClearCallback();
    }
    observers.clear();
    LOG_DEBUG("All observers unsubscribed success.");
    return hasFailed ? E_ERROR : E_OK;
}

napi_value PreferencesProxy::RegisterDataObserver(napi_env env, size_t argc, napi_value *argv, napi_value self)
{
    const size_t funcIndex = 2; // 2 is the index of the callback function
    // This interface must have 3 parameters.
    PRE_NAPI_ASSERT(env, argc == 3, std::make_shared<ParamNumError>("3"));
    bool isArray = false;
    NAPI_CALL(env, napi_is_array(env, argv[1], &isArray));
    PRE_NAPI_ASSERT(env, isArray == true,
        std::make_shared<ParamTypeError>("The keys must be Array."));

    std::vector<std::string> keys;
    int errCode = JSUtils::Convert2NativeValue(env, argv[1], keys);
    PRE_NAPI_ASSERT(env, errCode == napi_ok && !keys.empty(),
        std::make_shared<ParamTypeError>("The keys must be Array<string>."));

    napi_valuetype type;
    NAPI_CALL(env, napi_typeof(env, argv[funcIndex], &type));