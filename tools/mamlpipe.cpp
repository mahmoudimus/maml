#include "maml/v1_pipeline.hpp"
// mamlpipe -- run a locator pipeline against an image and report the addresses.
//
// A pipeline composes the substrate generate.hpp derives from image bytes:
//
//     str("text") -> xrefs -> func
//
// Discovery aid: find an address so a caller can hand it to generate::verified().
//
// Usage:  mamlpipe <image> --ranges <manifest> "<pipeline>" [--trace]
//         mamlpipe --batch <jobfile> --image <image> --ranges <manifest>
//
// The manifest is the line format tools/durability/flatten.py emits:
//     size N
//     code A B
//     rodata A B
//     function ENTRY A B
// Addresses are RVAs into a flat image (offset 0 in the file is RVA 0), not a
// PE on disk.
//
// Jobfile: one job per line, `name <TAB> pipeline`.
//
// OUTPUT SHAPE, and it differs between the two modes on purpose, matching
// mamlscan: single-shot output is SPACE separated, batch output is TAB
// separated. A parser that splits batch output on spaces, or single-shot
// output on tabs, sees the wrong number of fields -- that has bitten here.
#include "maml/generate.hpp"
#include <cstdio>
#include <cstring>
#include <fstream>
#include <string>
#include <vector>

using namespace maml;

namespace {

    std::vector<uint8_t> load(const std::string& path) {
        std::ifstream f(path, std::ios::binary | std::ios::ate);
        if (!f)
            return {};
        const std::streamsize n = f.tellg();
        f.seekg(0);
        std::vector<uint8_t> buf(static_cast<size_t>(n));
        f.read(reinterpret_cast<char*>(buf.data()), n);
        return buf;
    }

    struct Manifest {
        bool ok = false;
        uint64_t size = 0; // 0 = the manifest did not say
        std::vector<generate::Range> code, rodata, instructions, data;
        uint64_t base = 0;
        bool has_base = false;
        std::map<uint64_t, uint64_t> pointers;
        std::vector<generate::Function> functions;
        std::string error;
    };

    // Deliberately strict: a manifest line this does not understand is an error,
    // not a line skipped. A silently dropped `rodata` line would turn every `str`
    // stage into a clean, wrong "not found".
    Manifest read_manifest(const std::string& path) {
        Manifest m;
        std::ifstream f(path);
        if (!f) {
            m.error = "cannot open " + path;
            return m;
        }
        std::string line;
        size_t lineno = 0;
        while (std::getline(f, line)) {
            ++lineno;
            if (line.empty() || line[0] == '#')
                continue;
            char kind[32] = { 0 };
            unsigned long long a = 0, b = 0, c = 0;
            const int got = sscanf(line.c_str(), "%31s %llu %llu %llu", kind, &a, &b, &c);
            const std::string k(kind);
            if (got == 2 && k == "size") {
                m.size = a;
            } else if (got == 2 && k == "base") {
                if (m.has_base && m.base != a) {
                    m.error = "Conflicting base records";
                    return m;
                }
                m.has_base = true;
                m.base = a;
            } else if (got == 3 && k == "pointer") {
                auto [it, inserted] = m.pointers.emplace(a, b);
                if (!inserted && it->second != b) {
                    m.error = "Conflicting pointer mappings";
                    return m;
                }
            } else if (got == 3 && k == "data") {
                m.data.push_back({ a, b });
            } else if (got == 3 && k == "code") {
                m.code.push_back({ a, b });
            } else if (got == 3 && k == "rodata") {
                m.rodata.push_back({ a, b });
            } else if (got == 3 && k == "instruction") {
                m.instructions.push_back({ a, b });
            } else if (got == 4 && k == "function") {
                auto it = std::find_if(m.functions.begin(), m.functions.end(), [&](const auto& f) {
                    return f.entry == a;
                });
                if (it == m.functions.end())
                    m.functions.push_back({ a, { { b, c } } });
                else
                    it->spans.push_back({ b, c });

            } else {
                m.error = path + ":" + std::to_string(lineno) + ": unrecognised line";
                return m;
            }
        }
        if (!m.functions.empty()) {
            for (auto& f : m.functions) {
                for (auto r : f.spans)
                    if (r.begin >= r.end) {
                        m.error = path + ": empty or reversed function span";
                        return m;
                    }
                std::sort(f.spans.begin(), f.spans.end(), [](auto a, auto b) {
                    return a.begin < b.begin;
                });
                std::vector<generate::Range> merged;
                for (auto r : f.spans) {
                    if (!merged.empty() && r.begin <= merged.back().end)
                        merged.back().end = std::max(merged.back().end, r.end);
                    else
                        merged.push_back(r);
                }
                f.spans = std::move(merged);
            }
        }
        m.ok = true;
        return m;
    }

    generate::Image make_image(const std::vector<uint8_t>& bytes, const Manifest& m) {
        generate::Image img;
        img.bytes = std::span<const uint8_t>(bytes.data(), bytes.size());
        img.code = m.code;
        img.rodata = m.rodata;
        img.functions = m.functions;
        return img;
    }

    void usage() {
        fprintf(stderr,
            "usage: mamlpipe <image> --ranges <manifest> \"<pipeline>\" [--trace]\n"
            "       mamlpipe --batch <jobfile> --image <image> --ranges <manifest>\n"
            "\n"
            "stages: str(\"text\") | bytes(\"pattern\") | find(\"pattern\")\n"
            "        | before(\"pattern\", within=N) | after(\"pattern\", within=N)\n"
            "        | capture(\"name\") | xrefs | callers | func | func:strict | func:loose\n"
            "        | ptrrefs | offset(N) | read_ptr | nth(N) | limit(N) | read(N) | all,  composed with ->\n"
            "        a pipeline yields exactly one value: a final match stage yields its one capture (or its\n"
            "        start address if it declares none); no value is a miss, several are a Cardinality error;\n"
            "        end with all to keep every result. patterns may use instruction tokens <mov gpr, [%%a+disp(d)]>\n"
            "manifest lines: size N | code A B | rodata A B | instruction A B | function ENTRY A B | data A B | base N | pointer RAW LOGICAL\n");
    }

} // namespace

int main(int argc, char** argv) {
    std::string image, ranges, jobfile, source;
    bool batch = false, trace = false;
    std::vector<std::string> positional;

    for (int i = 1; i < argc; ++i) {
        const std::string a = argv[i];
        if (a == "--dialect") {
            if (i + 1 == argc || std::string(argv[++i]) != "maml-v1") {
                fprintf(stderr, "Unknown dialect; MAML is v1 only\n");
                return 2;
            }
        } else if (a == "--batch" && i + 1 < argc) {
            batch = true;
            jobfile = argv[++i];
        } else if (a == "--image" && i + 1 < argc) {
            image = argv[++i];
        } else if (a == "--ranges" && i + 1 < argc) {
            ranges = argv[++i];
        } else if (a == "--trace") {
            trace = true;
        } else if (a == "-h" || a == "--help") {
            usage();
            return 2;
        } else if (!a.empty() && a[0] == '-' && a != "-") {
            fprintf(stderr, "unknown option %s\n", a.c_str());
            usage();
            return 2;
        } else {
            positional.push_back(a);
        }
    }

    if (batch) {
        if (image.empty() && !positional.empty())
            image = positional[0];
    } else {
        if (positional.size() >= 1)
            image = positional[0];
        if (positional.size() >= 2)
            source = positional[1];
    }

    if (image.empty() || ranges.empty() || (batch ? jobfile.empty() : source.empty())) {
        usage();
        return 2;
    }

    const Manifest m = read_manifest(ranges);
    if (!m.ok) {
        fprintf(stderr, "%s\n", m.error.c_str());
        return 2;
    }
    const std::vector<uint8_t> bytes = load(image);
    if (bytes.empty()) {
        fprintf(stderr, "cannot read %s\n", image.c_str());
        return 2;
    }
    // A manifest describing a different image than the one loaded would put
    // every range at the wrong place, and the pipeline would answer cleanly
    // and wrongly. Say so rather than proceeding silently.
    if (m.size && m.size != bytes.size())
        fprintf(stderr, "warning: manifest says size %llu, %s is %zu bytes\n",
            (unsigned long long)m.size, image.c_str(), bytes.size());

    const generate::Image img = make_image(bytes, m);

    auto execute = [&](const std::string& text, const std::string& name) {
        try {
            const auto result = v1::Pipeline(text).run(v1::Image{ bytes, m.base, m.pointers }, img.code, img.rodata, img.functions, m.instructions, m.data);
            if (!name.empty())
                printf("%s\t", name.c_str());
            printf("%s %s=%zu", result.ok() ? "OK" : "NONE", result.is_matches ? "matches" : "values",
                result.is_matches ? result.matches.size() : result.values.size());
            auto print_value = [](const maml::v1::Value& value) {
                const bool negative = value.is_signed() && value.as_signed() < 0;
                const auto magnitude = negative ? uint64_t(0) - value.value : value.value;
                printf("%s%llx:%s:%s", negative ? "-" : "", (unsigned long long)magnitude, value.kind.c_str(), value.space.c_str());
            };
            for (const auto& match : result.matches) {
                printf(" %llx", (unsigned long long)match.offset);
                for (const auto& c : match.captures) {
                    printf("{%s=", c.name.c_str());
                    print_value(c.data);
                    printf("}");
                }
            }
            for (const auto& value : result.values) {
                printf(" ");
                print_value(value);
            }
            printf("\n");
            if (trace)
                for (const auto& t : result.trace) {
                    fprintf(stderr, "%s %zu -> %zu\n", t.stage.c_str(), t.into, t.out);
                    if (t.pointer_stats) {
                        fprintf(stderr, "  candidates=%zu mapped=%zu unmapped=%zu invalid=%zu output=%zu\n", t.candidates, t.mapped, t.unmapped, t.invalid, t.out);
                        for (auto r : t.searched_ranges)
                            fprintf(stderr, "  range=%llu..%llu\n", (unsigned long long)r.begin, (unsigned long long)r.end);
                    }
                }
            return result.ok();
        } catch (const std::exception& e) {
            printf("%s%sERR %s\n", name.c_str(), name.empty() ? "" : "\t", e.what());
            return false;
        }
    };
    if (!batch)
        return execute(source, "") ? 0 : 1;
    std::ifstream jobs(jobfile);
    if (!jobs) {
        fprintf(stderr, "Cannot open %s\n", jobfile.c_str());
        return 2;
    }
    std::string line;
    bool ok = true;
    while (std::getline(jobs, line)) {
        if (line.empty())
            continue;
        const size_t tab = line.find('\t');
        if (tab == std::string::npos) {
            printf("ERR malformed pipeline job\n");
            ok = false;
            continue;
        }
        if (!execute(line.substr(tab + 1), line.substr(0, tab)))
            ok = false;
    }
    return ok ? 0 : 1;
}
