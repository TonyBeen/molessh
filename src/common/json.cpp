#include "molessh/json.hpp"

#include <c4core.hpp>

#include <cstdlib>
#include <limits>

namespace molessh {

namespace {

yyjson_mut_val* MakeUint64StrVal(yyjson_mut_doc* doc, uint64_t v) noexcept {
    if (doc == nullptr) {
        return nullptr;
    }
    char buf[32];
    const size_t len = c4::utoa(c4::substr(buf, sizeof(buf)), v);
    return yyjson_mut_strncpy(doc, buf, len);
}

bool ParseStrictDecimalUint64(std::string_view s, uint64_t& out) noexcept {
    if (s.empty()) {
        return false;
    }
    if (s == "0") {
        out = 0;
        return true;
    }
    if (s[0] < '1' || s[0] > '9') {
        return false;
    }
    for (size_t i = 1; i < s.size(); ++i) {
        if (s[i] < '0' || s[i] > '9') {
            return false;
        }
    }
    const c4::csubstr cs(s.data(), s.size());
    if (c4::overflows<uint64_t>(cs)) {
        return false;
    }
    return c4::atou(cs, &out);
}

}  // namespace

JsonVal::ArrayIter::ArrayIter(yyjson_val* arr) noexcept {
    if (arr != nullptr && yyjson_is_arr(arr)) {
        yyjson_arr_iter_init(arr, &m_iter);
        m_cur = yyjson_arr_iter_next(&m_iter);
    }
}

JsonVal::ArrayIter& JsonVal::ArrayIter::operator++() noexcept {
    if (m_cur != nullptr) {
        m_cur = yyjson_arr_iter_next(&m_iter);
    }
    return *this;
}

JsonVal::ObjectIter::ObjectIter(yyjson_val* obj) noexcept {
    if (obj != nullptr && yyjson_is_obj(obj)) {
        yyjson_obj_iter_init(obj, &m_iter);
        m_key = yyjson_obj_iter_next(&m_iter);
    }
}

JsonVal::ObjectIter& JsonVal::ObjectIter::operator++() noexcept {
    if (m_key != nullptr) {
        m_key = yyjson_obj_iter_next(&m_iter);
    }
    return *this;
}

JsonVal::ObjectEntry JsonVal::ObjectIter::operator*() const noexcept {
    if (m_key == nullptr) {
        return ObjectEntry{{}, JsonVal{}};
    }
    const char* keyStr = yyjson_get_str(m_key);
    const size_t keyLen = yyjson_get_len(m_key);
    return ObjectEntry{
        keyStr != nullptr ? std::string_view(keyStr, keyLen) : std::string_view{},
        JsonVal(yyjson_obj_iter_get_val(m_key)),
    };
}

size_t JsonVal::size() const noexcept {
    if (m_val == nullptr) {
        return 0;
    }
    if (yyjson_is_arr(m_val)) {
        return yyjson_arr_size(m_val);
    }
    if (yyjson_is_obj(m_val)) {
        return yyjson_obj_size(m_val);
    }
    return 0;
}

bool JsonVal::contains(std::string_view key) const noexcept {
    return (*this)[key].isValid();
}

JsonVal JsonVal::operator[](std::string_view key) const noexcept {
    if (m_val == nullptr || !yyjson_is_obj(m_val)) {
        return JsonVal{};
    }
    return JsonVal(yyjson_obj_getn(m_val, key.data() != nullptr ? key.data() : "", key.size()));
}

JsonVal JsonVal::operator[](size_t index) const noexcept {
    if (m_val == nullptr || !yyjson_is_arr(m_val)) {
        return JsonVal{};
    }
    return JsonVal(yyjson_arr_get(m_val, index));
}

std::string_view JsonVal::asStringView(std::string_view fallback) const noexcept {
    std::string_view out;
    return getStringView(out) ? out : fallback;
}

std::string JsonVal::asString(std::string fallback) const noexcept {
    std::string_view sv;
    if (getStringView(sv)) {
        return std::string(sv);
    }
    return fallback;
}

bool JsonVal::getString(std::string& out) const noexcept {
    std::string_view sv;
    if (!getStringView(sv)) {
        return false;
    }
    out.assign(sv.data(), sv.size());
    return true;
}

bool JsonVal::getStringView(std::string_view& out) const noexcept {
    if (m_val == nullptr || !yyjson_is_str(m_val)) {
        return false;
    }
    const char* str = yyjson_get_str(m_val);
    const size_t len = yyjson_get_len(m_val);
    out = (str != nullptr) ? std::string_view(str, len) : std::string_view{};
    return true;
}

bool JsonVal::getInt64(int64_t& out) const noexcept {
    if (m_val == nullptr) {
        return false;
    }
    if (yyjson_is_sint(m_val)) {
        out = yyjson_get_sint(m_val);
        return true;
    }
    if (yyjson_is_uint(m_val)) {
        const uint64_t u = yyjson_get_uint(m_val);
        if (u <= static_cast<uint64_t>(std::numeric_limits<int64_t>::max())) {
            out = static_cast<int64_t>(u);
            return true;
        }
    }
    return false;
}

bool JsonVal::getUint64(uint64_t& out) const noexcept {
    if (m_val == nullptr || !yyjson_is_uint(m_val)) {
        return false;
    }
    out = yyjson_get_uint(m_val);
    return true;
}

bool JsonVal::getDouble(double& out) const noexcept {
    if (m_val == nullptr || !yyjson_is_num(m_val)) {
        return false;
    }
    out = yyjson_get_num(m_val);
    return true;
}

bool JsonVal::getBool(bool& out) const noexcept {
    if (m_val == nullptr || !yyjson_is_bool(m_val)) {
        return false;
    }
    out = yyjson_get_bool(m_val);
    return true;
}

bool JsonVal::getUint64String(uint64_t& out) const noexcept {
    std::string_view sv;
    if (!getStringView(sv)) {
        return false;
    }
    return ParseStrictDecimalUint64(sv, out);
}

void JsonKeyProxy::putVal(yyjson_mut_val* val) noexcept {
    if (m_doc == nullptr || m_obj == nullptr || val == nullptr || !yyjson_mut_is_obj(m_obj)) {
        return;
    }
    const char* keyPtr = m_key.data() != nullptr ? m_key.data() : "";
    yyjson_mut_val* keyVal = yyjson_mut_strncpy(m_doc, keyPtr, m_key.size());
    if (keyVal != nullptr) {
        yyjson_mut_obj_put(m_obj, keyVal, val);
    }
}

JsonKeyProxy& JsonKeyProxy::operator=(std::nullptr_t) noexcept {
    if (m_doc != nullptr) {
        putVal(yyjson_mut_null(m_doc));
    }
    return *this;
}

JsonKeyProxy& JsonKeyProxy::operator=(bool v) noexcept {
    if (m_doc != nullptr) {
        putVal(yyjson_mut_bool(m_doc, v));
    }
    return *this;
}

JsonKeyProxy& JsonKeyProxy::operator=(int v) noexcept {
    if (m_doc != nullptr) {
        putVal(yyjson_mut_sint(m_doc, static_cast<int64_t>(v)));
    }
    return *this;
}

JsonKeyProxy& JsonKeyProxy::operator=(int64_t v) noexcept {
    if (m_doc != nullptr) {
        putVal(yyjson_mut_sint(m_doc, v));
    }
    return *this;
}

JsonKeyProxy& JsonKeyProxy::operator=(uint64_t v) noexcept {
    if (m_doc != nullptr) {
        putVal(yyjson_mut_uint(m_doc, v));
    }
    return *this;
}

JsonKeyProxy& JsonKeyProxy::operator=(double v) noexcept {
    if (m_doc != nullptr) {
        putVal(yyjson_mut_real(m_doc, v));
    }
    return *this;
}

JsonKeyProxy& JsonKeyProxy::operator=(const char* v) noexcept {
    return (*this = (v != nullptr ? std::string_view(v) : std::string_view{}));
}

JsonKeyProxy& JsonKeyProxy::operator=(std::string_view v) noexcept {
    if (m_doc != nullptr) {
        const char* ptr = v.data() != nullptr ? v.data() : "";
        putVal(yyjson_mut_strncpy(m_doc, ptr, v.size()));
    }
    return *this;
}

JsonKeyProxy& JsonKeyProxy::operator=(const std::string& v) noexcept {
    return (*this = std::string_view(v));
}

JsonKeyProxy& JsonKeyProxy::operator=(JsonUint64Str v) noexcept {
    if (m_doc != nullptr) {
        putVal(MakeUint64StrVal(m_doc, v.value));
    }
    return *this;
}

JsonKeyProxy& JsonKeyProxy::operator=(const JsonMutVal& v) noexcept {
    if (m_doc != nullptr && v.doc() == m_doc && v.raw() != nullptr) {
        putVal(v.raw());
    }
    return *this;
}

JsonMutVal JsonMutVal::addObject(std::string_view key) noexcept {
    if (m_doc == nullptr || m_val == nullptr || !yyjson_mut_is_obj(m_val)) {
        return JsonMutVal{};
    }
    yyjson_mut_val* child = yyjson_mut_obj(m_doc);
    const char* keyPtr = key.data() != nullptr ? key.data() : "";
    yyjson_mut_val* keyVal = yyjson_mut_strncpy(m_doc, keyPtr, key.size());
    if (child == nullptr || keyVal == nullptr || !yyjson_mut_obj_put(m_val, keyVal, child)) {
        return JsonMutVal{};
    }
    return JsonMutVal(m_doc, child);
}

JsonMutVal JsonMutVal::addArray(std::string_view key) noexcept {
    if (m_doc == nullptr || m_val == nullptr || !yyjson_mut_is_obj(m_val)) {
        return JsonMutVal{};
    }
    yyjson_mut_val* child = yyjson_mut_arr(m_doc);
    const char* keyPtr = key.data() != nullptr ? key.data() : "";
    yyjson_mut_val* keyVal = yyjson_mut_strncpy(m_doc, keyPtr, key.size());
    if (child == nullptr || keyVal == nullptr || !yyjson_mut_obj_put(m_val, keyVal, child)) {
        return JsonMutVal{};
    }
    return JsonMutVal(m_doc, child);
}

JsonMutVal JsonMutVal::appendObject() noexcept {
    if (m_doc == nullptr || m_val == nullptr || !yyjson_mut_is_arr(m_val)) {
        return JsonMutVal{};
    }
    yyjson_mut_val* child = yyjson_mut_obj(m_doc);
    if (child == nullptr || !yyjson_mut_arr_append(m_val, child)) {
        return JsonMutVal{};
    }
    return JsonMutVal(m_doc, child);
}

JsonMutVal JsonMutVal::appendArray() noexcept {
    if (m_doc == nullptr || m_val == nullptr || !yyjson_mut_is_arr(m_val)) {
        return JsonMutVal{};
    }
    yyjson_mut_val* child = yyjson_mut_arr(m_doc);
    if (child == nullptr || !yyjson_mut_arr_append(m_val, child)) {
        return JsonMutVal{};
    }
    return JsonMutVal(m_doc, child);
}

bool JsonMutVal::append(std::nullptr_t) noexcept {
    return m_doc != nullptr && m_val != nullptr && yyjson_mut_is_arr(m_val) &&
           yyjson_mut_arr_append(m_val, yyjson_mut_null(m_doc));
}

bool JsonMutVal::append(bool v) noexcept {
    return m_doc != nullptr && m_val != nullptr && yyjson_mut_is_arr(m_val) &&
           yyjson_mut_arr_append(m_val, yyjson_mut_bool(m_doc, v));
}

bool JsonMutVal::append(int v) noexcept {
    return append(static_cast<int64_t>(v));
}

bool JsonMutVal::append(int64_t v) noexcept {
    return m_doc != nullptr && m_val != nullptr && yyjson_mut_is_arr(m_val) &&
           yyjson_mut_arr_append(m_val, yyjson_mut_sint(m_doc, v));
}

bool JsonMutVal::append(uint64_t v) noexcept {
    return m_doc != nullptr && m_val != nullptr && yyjson_mut_is_arr(m_val) &&
           yyjson_mut_arr_append(m_val, yyjson_mut_uint(m_doc, v));
}

bool JsonMutVal::append(double v) noexcept {
    return m_doc != nullptr && m_val != nullptr && yyjson_mut_is_arr(m_val) &&
           yyjson_mut_arr_append(m_val, yyjson_mut_real(m_doc, v));
}

bool JsonMutVal::append(const char* v) noexcept {
    return append(v != nullptr ? std::string_view(v) : std::string_view{});
}

bool JsonMutVal::append(std::string_view v) noexcept {
    const char* ptr = v.data() != nullptr ? v.data() : "";
    return m_doc != nullptr && m_val != nullptr && yyjson_mut_is_arr(m_val) &&
           yyjson_mut_arr_append(m_val, yyjson_mut_strncpy(m_doc, ptr, v.size()));
}

bool JsonMutVal::append(const std::string& v) noexcept {
    return append(std::string_view(v));
}

bool JsonMutVal::append(JsonUint64Str v) noexcept {
    return m_doc != nullptr && m_val != nullptr && yyjson_mut_is_arr(m_val) &&
           yyjson_mut_arr_append(m_val, MakeUint64StrVal(m_doc, v.value));
}

JsonDoc::~JsonDoc() noexcept {
    reset();
}

JsonDoc::JsonDoc(JsonDoc&& other) noexcept : m_doc(other.m_doc), m_mutDoc(other.m_mutDoc) {
    other.m_doc = nullptr;
    other.m_mutDoc = nullptr;
}

JsonDoc& JsonDoc::operator=(JsonDoc&& other) noexcept {
    if (this != &other) {
        reset();
        m_doc = other.m_doc;
        m_mutDoc = other.m_mutDoc;
        other.m_doc = nullptr;
        other.m_mutDoc = nullptr;
    }
    return *this;
}

void JsonDoc::reset() noexcept {
    if (m_doc != nullptr) {
        yyjson_doc_free(m_doc);
        m_doc = nullptr;
    }
    if (m_mutDoc != nullptr) {
        yyjson_mut_doc_free(m_mutDoc);
        m_mutDoc = nullptr;
    }
}

bool JsonDoc::Parse(std::string_view text, JsonDoc& outDoc, std::string* errOut) noexcept {
    outDoc.reset();
    yyjson_read_err err{};
    yyjson_doc* doc = yyjson_read_opts(const_cast<char*>(text.data()), text.size(), YYJSON_READ_NOFLAG, nullptr, &err);
    if (doc == nullptr) {
        if (errOut != nullptr) {
            *errOut = (err.msg != nullptr) ? std::string(err.msg) : "invalid JSON";
        }
        return false;
    }
    outDoc.m_doc = doc;
    return true;
}

JsonDoc JsonDoc::Object() noexcept {
    JsonDoc doc;
    doc.m_mutDoc = yyjson_mut_doc_new(nullptr);
    if (doc.m_mutDoc != nullptr) {
        yyjson_mut_val* root = yyjson_mut_obj(doc.m_mutDoc);
        yyjson_mut_doc_set_root(doc.m_mutDoc, root);
    }
    return doc;
}

JsonDoc JsonDoc::Array() noexcept {
    JsonDoc doc;
    doc.m_mutDoc = yyjson_mut_doc_new(nullptr);
    if (doc.m_mutDoc != nullptr) {
        yyjson_mut_val* root = yyjson_mut_arr(doc.m_mutDoc);
        yyjson_mut_doc_set_root(doc.m_mutDoc, root);
    }
    return doc;
}

JsonVal JsonDoc::root() const noexcept {
    if (m_doc == nullptr) {
        return JsonVal{};
    }
    return JsonVal(yyjson_doc_get_root(m_doc));
}

JsonMutVal JsonDoc::mutRoot() noexcept {
    if (m_mutDoc == nullptr) {
        return JsonMutVal{};
    }
    return JsonMutVal(m_mutDoc, yyjson_mut_doc_get_root(m_mutDoc));
}

std::string JsonDoc::dump(bool pretty) const noexcept {
    const yyjson_write_flag flags = pretty ? YYJSON_WRITE_PRETTY : YYJSON_WRITE_NOFLAG;
    char* raw = nullptr;
    size_t len = 0;
    if (m_mutDoc != nullptr) {
        raw = yyjson_mut_write(m_mutDoc, flags, &len);
    } else if (m_doc != nullptr) {
        raw = yyjson_write(m_doc, flags, &len);
    }
    if (raw == nullptr) {
        return "";
    }
    std::string out(raw, len);
    std::free(raw);
    return out;
}

}  // namespace molessh
