#pragma once

#include <yyjson.h>

#include <cstddef>
#include <cstdint>
#include <iterator>
#include <string>
#include <string_view>

namespace molessh {

struct JsonUint64Str {
    uint64_t value{0};
};

class JsonVal;

class JsonVal {
public:
    class ArrayIter {
    public:
        using iterator_category = std::input_iterator_tag;
        using value_type = JsonVal;
        using difference_type = std::ptrdiff_t;

        ArrayIter() noexcept = default;
        explicit ArrayIter(yyjson_val* arr) noexcept;

        ArrayIter& operator++() noexcept;
        [[nodiscard]] JsonVal operator*() const noexcept { return JsonVal(m_cur); }
        [[nodiscard]] bool operator==(const ArrayIter& other) const noexcept { return m_cur == other.m_cur; }
        [[nodiscard]] bool operator!=(const ArrayIter& other) const noexcept { return m_cur != other.m_cur; }

    private:
        yyjson_arr_iter m_iter{};
        yyjson_val* m_cur{nullptr};
    };

    class ArrayView {
    public:
        explicit ArrayView(yyjson_val* arr) noexcept : m_arr(arr) {}
        [[nodiscard]] ArrayIter begin() const noexcept { return ArrayIter(m_arr); }
        [[nodiscard]] ArrayIter end() const noexcept { return ArrayIter(); }

    private:
        yyjson_val* m_arr{nullptr};
    };

    struct ObjectEntry;

    class ObjectIter {
    public:
        using iterator_category = std::input_iterator_tag;
        using value_type = ObjectEntry;
        using difference_type = std::ptrdiff_t;

        ObjectIter() noexcept = default;
        explicit ObjectIter(yyjson_val* obj) noexcept;

        ObjectIter& operator++() noexcept;
        [[nodiscard]] ObjectEntry operator*() const noexcept;
        [[nodiscard]] bool operator==(const ObjectIter& other) const noexcept { return m_key == other.m_key; }
        [[nodiscard]] bool operator!=(const ObjectIter& other) const noexcept { return m_key != other.m_key; }

    private:
        yyjson_obj_iter m_iter{};
        yyjson_val* m_key{nullptr};
    };

    class ObjectView {
    public:
        explicit ObjectView(yyjson_val* obj) noexcept : m_obj(obj) {}
        [[nodiscard]] ObjectIter begin() const noexcept { return ObjectIter(m_obj); }
        [[nodiscard]] ObjectIter end() const noexcept { return ObjectIter(); }

    private:
        yyjson_val* m_obj{nullptr};
    };

    JsonVal() noexcept = default;
    explicit JsonVal(yyjson_val* val) noexcept : m_val(val) {}

    [[nodiscard]] bool isValid() const noexcept { return m_val != nullptr; }
    [[nodiscard]] explicit operator bool() const noexcept { return isValid(); }

    [[nodiscard]] bool isNull() const noexcept { return m_val != nullptr && yyjson_is_null(m_val); }
    [[nodiscard]] bool isBool() const noexcept { return m_val != nullptr && yyjson_is_bool(m_val); }
    [[nodiscard]] bool isInt() const noexcept { return m_val != nullptr && yyjson_is_int(m_val); }
    [[nodiscard]] bool isUint() const noexcept { return m_val != nullptr && yyjson_is_uint(m_val); }
    [[nodiscard]] bool isNumber() const noexcept { return m_val != nullptr && yyjson_is_num(m_val); }
    [[nodiscard]] bool isString() const noexcept { return m_val != nullptr && yyjson_is_str(m_val); }
    [[nodiscard]] bool isArray() const noexcept { return m_val != nullptr && yyjson_is_arr(m_val); }
    [[nodiscard]] bool isObject() const noexcept { return m_val != nullptr && yyjson_is_obj(m_val); }

    [[nodiscard]] size_t size() const noexcept;
    [[nodiscard]] bool empty() const noexcept { return size() == 0; }
    [[nodiscard]] bool contains(std::string_view key) const noexcept;

    [[nodiscard]] JsonVal operator[](std::string_view key) const noexcept;
    [[nodiscard]] JsonVal operator[](size_t index) const noexcept;

    [[nodiscard]] std::string_view asStringView(std::string_view fallback = {}) const noexcept;
    [[nodiscard]] std::string asString(std::string fallback = {}) const noexcept;

    [[nodiscard]] bool getString(std::string& out) const noexcept;
    [[nodiscard]] bool getStringView(std::string_view& out) const noexcept;
    [[nodiscard]] bool getInt64(int64_t& out) const noexcept;
    [[nodiscard]] bool getUint64(uint64_t& out) const noexcept;
    [[nodiscard]] bool getDouble(double& out) const noexcept;
    [[nodiscard]] bool getBool(bool& out) const noexcept;
    // Parses strict decimal Uint64String (non-empty, "0" or [1-9][0-9]*, no overflow)
    [[nodiscard]] bool getUint64String(uint64_t& out) const noexcept;

    [[nodiscard]] ArrayView array() const noexcept { return ArrayView(isArray() ? m_val : nullptr); }
    [[nodiscard]] ObjectView object() const noexcept { return ObjectView(isObject() ? m_val : nullptr); }

    [[nodiscard]] yyjson_val* raw() const noexcept { return m_val; }

private:
    yyjson_val* m_val{nullptr};
};

struct JsonVal::ObjectEntry {
    std::string_view key;
    JsonVal value;
};

class JsonMutVal;

class JsonKeyProxy {
public:
    JsonKeyProxy(yyjson_mut_doc* doc, yyjson_mut_val* obj, std::string_view key,
                 yyjson_val* readParent = nullptr) noexcept
        : m_doc(doc),
          m_obj(obj),
          m_key(key),
          m_readVal(readParent != nullptr
                        ? yyjson_obj_getn(readParent, key.data() != nullptr ? key.data() : "", key.size())
                        : nullptr) {}

    JsonKeyProxy& operator=(std::nullptr_t) noexcept;
    JsonKeyProxy& operator=(bool v) noexcept;
    JsonKeyProxy& operator=(int v) noexcept;
    JsonKeyProxy& operator=(int64_t v) noexcept;
    JsonKeyProxy& operator=(uint64_t v) noexcept;
    JsonKeyProxy& operator=(double v) noexcept;
    JsonKeyProxy& operator=(const char* v) noexcept;
    JsonKeyProxy& operator=(std::string_view v) noexcept;
    JsonKeyProxy& operator=(const std::string& v) noexcept;
    JsonKeyProxy& operator=(JsonUint64Str v) noexcept;
    JsonKeyProxy& operator=(const JsonMutVal& v) noexcept;

    [[nodiscard]] operator JsonVal() const noexcept { return JsonVal(m_readVal); }
    [[nodiscard]] bool isValid() const noexcept { return JsonVal(m_readVal).isValid(); }
    [[nodiscard]] explicit operator bool() const noexcept { return isValid(); }

    [[nodiscard]] bool isNull() const noexcept { return JsonVal(m_readVal).isNull(); }
    [[nodiscard]] bool isBool() const noexcept { return JsonVal(m_readVal).isBool(); }
    [[nodiscard]] bool isInt() const noexcept { return JsonVal(m_readVal).isInt(); }
    [[nodiscard]] bool isUint() const noexcept { return JsonVal(m_readVal).isUint(); }
    [[nodiscard]] bool isNumber() const noexcept { return JsonVal(m_readVal).isNumber(); }
    [[nodiscard]] bool isString() const noexcept { return JsonVal(m_readVal).isString(); }
    [[nodiscard]] bool isArray() const noexcept { return JsonVal(m_readVal).isArray(); }
    [[nodiscard]] bool isObject() const noexcept { return JsonVal(m_readVal).isObject(); }

    [[nodiscard]] size_t size() const noexcept { return JsonVal(m_readVal).size(); }
    [[nodiscard]] bool empty() const noexcept { return JsonVal(m_readVal).empty(); }
    [[nodiscard]] bool contains(std::string_view key) const noexcept { return JsonVal(m_readVal).contains(key); }

    [[nodiscard]] JsonVal operator[](std::string_view key) const noexcept { return JsonVal(m_readVal)[key]; }
    [[nodiscard]] JsonVal operator[](size_t index) const noexcept { return JsonVal(m_readVal)[index]; }

    [[nodiscard]] std::string_view asStringView(std::string_view fallback = {}) const noexcept {
        return JsonVal(m_readVal).asStringView(fallback);
    }
    [[nodiscard]] std::string asString(std::string fallback = {}) const noexcept {
        return JsonVal(m_readVal).asString(std::move(fallback));
    }
    [[nodiscard]] bool getString(std::string& out) const noexcept { return JsonVal(m_readVal).getString(out); }
    [[nodiscard]] bool getStringView(std::string_view& out) const noexcept {
        return JsonVal(m_readVal).getStringView(out);
    }
    [[nodiscard]] bool getInt64(int64_t& out) const noexcept { return JsonVal(m_readVal).getInt64(out); }
    [[nodiscard]] bool getUint64(uint64_t& out) const noexcept { return JsonVal(m_readVal).getUint64(out); }
    [[nodiscard]] bool getDouble(double& out) const noexcept { return JsonVal(m_readVal).getDouble(out); }
    [[nodiscard]] bool getBool(bool& out) const noexcept { return JsonVal(m_readVal).getBool(out); }
    [[nodiscard]] bool getUint64String(uint64_t& out) const noexcept {
        return JsonVal(m_readVal).getUint64String(out);
    }
    [[nodiscard]] JsonVal::ArrayView array() const noexcept { return JsonVal(m_readVal).array(); }
    [[nodiscard]] JsonVal::ObjectView object() const noexcept { return JsonVal(m_readVal).object(); }

private:
    void putVal(yyjson_mut_val* val) noexcept;

    yyjson_mut_doc* m_doc{nullptr};
    yyjson_mut_val* m_obj{nullptr};
    std::string_view m_key;
    yyjson_val* m_readVal{nullptr};
};

class JsonMutVal {
public:
    JsonMutVal() noexcept = default;
    JsonMutVal(yyjson_mut_doc* doc, yyjson_mut_val* val) noexcept : m_doc(doc), m_val(val) {}

    [[nodiscard]] bool isValid() const noexcept { return m_doc != nullptr && m_val != nullptr; }
    [[nodiscard]] explicit operator bool() const noexcept { return isValid(); }

    [[nodiscard]] JsonKeyProxy operator[](std::string_view key) noexcept { return JsonKeyProxy(m_doc, m_val, key); }

    JsonMutVal addObject(std::string_view key) noexcept;
    JsonMutVal addArray(std::string_view key) noexcept;

    JsonMutVal appendObject() noexcept;
    JsonMutVal appendArray() noexcept;

    bool append(std::nullptr_t) noexcept;
    bool append(bool v) noexcept;
    bool append(int v) noexcept;
    bool append(int64_t v) noexcept;
    bool append(uint64_t v) noexcept;
    bool append(double v) noexcept;
    bool append(const char* v) noexcept;
    bool append(std::string_view v) noexcept;
    bool append(const std::string& v) noexcept;
    bool append(JsonUint64Str v) noexcept;

    [[nodiscard]] yyjson_mut_doc* doc() const noexcept { return m_doc; }
    [[nodiscard]] yyjson_mut_val* raw() const noexcept { return m_val; }

private:
    yyjson_mut_doc* m_doc{nullptr};
    yyjson_mut_val* m_val{nullptr};
};

class JsonDoc {
public:
    JsonDoc() noexcept = default;
    ~JsonDoc() noexcept;

    JsonDoc(const JsonDoc&) = delete;
    JsonDoc& operator=(const JsonDoc&) = delete;

    JsonDoc(JsonDoc&& other) noexcept;
    JsonDoc& operator=(JsonDoc&& other) noexcept;

    [[nodiscard]] static bool Parse(std::string_view text, JsonDoc& outDoc, std::string* errOut = nullptr) noexcept;
    [[nodiscard]] static JsonDoc Object() noexcept;
    [[nodiscard]] static JsonDoc Array() noexcept;
    [[nodiscard]] static JsonUint64Str Uint64Str(uint64_t v) noexcept { return JsonUint64Str{v}; }

    [[nodiscard]] bool isValid() const noexcept { return m_doc != nullptr || m_mutDoc != nullptr; }
    [[nodiscard]] explicit operator bool() const noexcept { return isValid(); }

    [[nodiscard]] JsonVal root() const noexcept;
    [[nodiscard]] JsonMutVal mutRoot() noexcept;

    [[nodiscard]] JsonVal operator[](std::string_view key) const noexcept { return root()[key]; }
    [[nodiscard]] JsonVal operator[](size_t index) const noexcept { return root()[index]; }
    [[nodiscard]] JsonKeyProxy operator[](std::string_view key) noexcept {
        return JsonKeyProxy(m_mutDoc, mutRoot().raw(), key, root().raw());
    }

    JsonMutVal addObject(std::string_view key) noexcept { return mutRoot().addObject(key); }
    JsonMutVal addArray(std::string_view key) noexcept { return mutRoot().addArray(key); }

    [[nodiscard]] std::string dump(bool pretty = false) const noexcept;

private:
    void reset() noexcept;

    yyjson_doc* m_doc{nullptr};
    yyjson_mut_doc* m_mutDoc{nullptr};
};

}  // namespace molessh
