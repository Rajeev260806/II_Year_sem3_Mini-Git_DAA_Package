#include <bits/stdc++.h>
#include <filesystem>
#include <openssl/sha.h>
#include <iomanip>

using namespace std;
namespace fs = std::filesystem;

// ---------------------- Merkle Tree ----------------------
class MerkleNode {
public:
    string hash;
    MerkleNode* left;
    MerkleNode* right;

    MerkleNode(string h) : hash(h), left(nullptr), right(nullptr) {}
};

class MerkleTree {
public:
    MerkleNode* root;

    string hashFunction(const string& data) {
        hash<string> h;
        return to_string(h(data));
    }

    MerkleNode* buildTree(vector<string>& hashes, int low, int high) {
        if (low > high) return nullptr;
        if (low == high)
            return new MerkleNode(hashFunction(hashes[low]));

        int mid = (low + high) / 2;
        MerkleNode* leftChild = buildTree(hashes, low, mid);
        MerkleNode* rightChild = buildTree(hashes, mid + 1, high);

        if (!rightChild) rightChild = leftChild;

        string combined = leftChild->hash + rightChild->hash;
        MerkleNode* parent = new MerkleNode(hashFunction(combined));
        parent->left = leftChild;
        parent->right = rightChild;
        return parent;
    }

    MerkleTree(vector<string>& fileContents) {
        if (fileContents.empty())
            root = nullptr;
        else
            root = buildTree(fileContents, 0, fileContents.size() - 1);
    }

    string getRootHash() const { return root ? root->hash : ""; }
};

//Helpers for Serialisation
void writeString(ostream& os, const string& s)
{
    uint32_t len = static_cast<uint32_t>(s.size());
    os.write(reinterpret_cast<const char*>(&len), sizeof(len));
    os.write(s.data(), len);
}

string readString(istream& is)
{
    uint32_t len;
    if (!is.read(reinterpret_cast<char*>(&len), sizeof(len))) throw runtime_error("readString: unable to read length");
    string s(len, '\0');
    if (!is.read(&s[0], len)) throw runtime_error("readString: unable to read data");
    return s;
}

static vector<string> splitString(const string& s, char delim = ',')
{
    vector<string> out;
    string cur;
    for (char ch : s) {
        if (ch == delim) {
            // trim whitespace
            size_t start = cur.find_first_not_of(" \t\n\r");
            size_t end = cur.find_last_not_of(" \t\n\r");
            if (start != string::npos && end != string::npos)
                out.push_back(cur.substr(start, end - start + 1));
            else if (!cur.empty())
                out.push_back(cur);
            cur.clear();
        } else {
            cur.push_back(ch);
        }
    }
    if (!cur.empty()) {
        size_t start = cur.find_first_not_of(" \t\n\r");
        size_t end = cur.find_last_not_of(" \t\n\r");
        if (start != string::npos && end != string::npos)
            out.push_back(cur.substr(start, end - start + 1));
        else
            out.push_back(cur);
    }
    return out;
}

string getTimestamp()
{
    auto now = chrono::system_clock::now();
    auto timestamp = chrono::duration_cast<chrono::milliseconds>(now.time_since_epoch()).count();
    return to_string(timestamp);
}

string getCurrentDate()
{
    auto now = chrono::system_clock::now();
    time_t t = chrono::system_clock::to_time_t(now);
    std::tm tm = *localtime(&t);
    std::ostringstream ss;
    ss << std::put_time(&tm, "%Y-%m-%d");
    return ss.str();
}

string createHashID(const string& username, const string& message)
{
    string final = username + message + getTimestamp();
    unsigned char hash[SHA256_DIGEST_LENGTH];
    SHA256((const unsigned char*)final.c_str(), final.size(), hash);
    std::ostringstream ss;
    ss << hex << setfill('0');
    for (int i = 0; i < SHA256_DIGEST_LENGTH; ++i)
        ss << setw(2) << (int)hash[i];
    return ss.str();
}

class Commit
{
private:
    string hashed_commitid; // unique id
    string commit_message;
    Commit* parent;
    map<string, string> files;
    string user_name;
    string user_mail;
    string date;
public:
    Commit(const string name, const string mail, const string message, const string date_)
    {
        parent = nullptr;
        user_name = name;
        user_mail = mail;
        date = date_;
        commit_message = message;
        hashed_commitid = createHashID(user_name, commit_message);
    }
    // For deserialization
    Commit()
    {
        parent = nullptr;
    }

    //Getter Functions
    const string& getId() const { return hashed_commitid; }
    const string& getMessage() const { return commit_message; }
    Commit* getParent() const { return parent; }
    const map<string,string>& getFiles() const { return files; }
    const string& getUserName() const { return user_name; }
    const string& getUserMail() const { return user_mail; }
    const string& getDate() const { return date; }

    //Setter Functions
    void setParent(Commit* p) { parent = p; }
    void setFiles(const map<string,string>& f) { files = f; }
    void setHashedCommitId(const string& id) {hashed_commitid = id;}
    void setCommitMessage(const string& message) {commit_message = message;}
    void addFile(const string& filename, const string& content) {files[filename] = content;}
    void setUserName(const string& name) {user_name = name;}
    void setUserMail(const string& mail) {user_mail = mail;}
    void setDate(const string& d) {date = d;}

    void display() const
    {
        cout << "id: " << hashed_commitid << endl;
        cout << "message: " << commit_message << endl;
        cout << "user name: " << user_name << endl;
        cout << "user mail: " << user_mail << endl;
        cout << "date: " << date << endl;
        cout << "parent id: " << (parent ? parent->getId() : string("NULL")) << endl;
        cout << "files:\n";
        for (auto &access : files) cout << "  " << access.first << " -> " << access.second << endl;
        cout << "---------------------------------\n";
    }

    // Serialize to stream (binary)
    void serialize(ostream& os) const  //binary file stream
    {
        writeString(os, hashed_commitid);
        writeString(os, commit_message);
        // write parent id (empty if no parent)
        writeString(os, parent ? parent->getId() : string());
        writeString(os, user_name);
        writeString(os, user_mail);
        writeString(os, date);
        // files: write count then pairs
        uint32_t files_count = static_cast<uint32_t>(files.size());
        os.write(reinterpret_cast<const char*>(&files_count), sizeof(files_count));
        for (auto &p : files) {
            writeString(os, p.first);
            writeString(os, p.second);
        }
    }

    // Deserialize single commit from stream
    static unique_ptr<Commit> deserialize(istream& is, string& out_parent_id)
    {
        auto c = make_unique<Commit>(); //Smart pointer is used for memory safety
        c->hashed_commitid = readString(is);
        c->commit_message = readString(is);
        out_parent_id = readString(is); 
        c->user_name = readString(is);
        c->user_mail = readString(is);
        c->date = readString(is);
        uint32_t files_count = 0;
        if (!is.read(reinterpret_cast<char*>(&files_count), sizeof(files_count))) throw runtime_error("deserialize: can't read files_count");
        for (uint32_t i = 0; i < files_count; ++i) {
            string k = readString(is);
            string v = readString(is);
            c->files.emplace(move(k), move(v));
        }
        return c;
    }
};

// append commit to a binary file
void appendCommitToFile(const Commit& c, const string& filename)
{
    ofstream ofs(filename, ios::binary | ios::app);
    if (!ofs) throw runtime_error("Could not open file for append");
    c.serialize(ofs);
}

// Append a commit to the file but write the provided parent id string
void appendCommitWithParentRaw(const Commit& c, const string& parent_raw, const string& filename)
{
    ofstream ofs(filename, ios::binary | ios::app);
    if (!ofs) throw runtime_error("Could not open file for append");

    writeString(ofs, c.getId());
    writeString(ofs, c.getMessage());
    writeString(ofs, parent_raw); // <-- write the raw parent(s) exactly as provided
    writeString(ofs, c.getUserName());
    writeString(ofs, c.getUserMail());
    writeString(ofs, c.getDate());

    const auto &files = c.getFiles();
    uint32_t files_count = static_cast<uint32_t>(files.size());
    ofs.write(reinterpret_cast<const char*>(&files_count), sizeof(files_count));
    for (auto &p : files) {
        writeString(ofs, p.first);
        writeString(ofs, p.second);
    }
    ofs.close();
}

// load all commits from file; returns vector of unique_ptr<Commit>
// and reconstructs parent pointers based on stored parent ids
vector<unique_ptr<Commit>> loadCommitsFromFile(const string& filename, unordered_map<string,string>& out_parent_raw_map)
{
    vector<unique_ptr<Commit>> commits;
    ifstream ifs(filename, ios::binary);
    if (!ifs) return commits; // file may not exist yet -> empty

    unordered_map<string, string> parent_map_raw;
    unordered_map<string, Commit*> id_to_ptr;

    while (ifs.peek() != EOF) {
        try {
            string parent_raw;
            auto c = Commit::deserialize(ifs, parent_raw);
            parent_map_raw[c->getId()] = parent_raw;
            id_to_ptr[c->getId()] = c.get();
            commits.push_back(move(c));
        } catch (const exception& e) {
            cerr << "Warning reading commits: " << e.what() << "\n";
            break;
        }
    }

    // Reconstruct legacy single-parent pointers (if parent_raw contained exactly one id)
    for (auto &up : commits) {
        string pid_raw = parent_map_raw[up->getId()];
        if (!pid_raw.empty()) {
            auto parts = splitString(pid_raw, ',');
            if (parts.size() == 1) {
                auto it = id_to_ptr.find(parts[0]);
                if (it != id_to_ptr.end()) up->setParent(it->second);
                else up->setParent(nullptr);
            } else {
                up->setParent(nullptr);
            }
        } else {
            up->setParent(nullptr);
        }
    }

    out_parent_raw_map = std::move(parent_map_raw);
    return commits;
}

void printLinearHistory(Commit* start)
{
    cout << "Linear Parent History Traversal" << endl;
    Commit* cur = start;
    while (cur) {
        cur->display();
        cur = cur->getParent();
    }
}

void buildDAGAndReport(const vector<unique_ptr<Commit>>& commits, const unordered_map<string,string>& parent_raw_map)
{
    cout << "\n=== DAG of every Commits ===\n";

    // Map id -> Commit* for easy lookup
    unordered_map<string, const Commit*> id_to_node;
    for (const auto &up : commits) id_to_node[up->getId()] = up.get();

    // Build parents_of: child_id -> vector<parent_id>
    unordered_map<string, vector<string>> parents_of;
    for (const auto &up : commits) {
        string child_id = up->getId();
        auto it = parent_raw_map.find(child_id);
        string raw = (it != parent_raw_map.end()) ? it->second : string();
        if (raw.empty()) {
            parents_of[child_id] = {};
        } else {
            vector<string> parts = splitString(raw, ',');
            parents_of[child_id] = parts;
        }
    }

    // Build children_of: parent_id -> vector<child_id>
    unordered_map<string, vector<string>> children_of;
    for (const auto &pr : parents_of) {
        const string &child = pr.first;
        for (const string &parent_id : pr.second) {
            if (!parent_id.empty())
                children_of[parent_id].push_back(child);
        }
    }

    // Print parents/children for each commit and detect merges/branches
    cout << "\n-- Nodes (parents and children) --\n";
    for (const auto &up : commits) {
        string id = up->getId();
        cout << "Commit: " << id << "\n";
        cout << "  Message: " << up->getMessage() << "\n";

        // print parents
        cout << "  Parents (" << parents_of[id].size() << "):\n";
        if (parents_of[id].empty()) cout << "    <none>\n";
        else {
            for (const auto &pid : parents_of[id]) {
                cout << "    " << pid;
                auto itn = id_to_node.find(pid);
                if (itn != id_to_node.end()) cout << "  (" << itn->second->getMessage() << ")";
                cout << "\n";
            }
        }

        // print children
        auto itc = children_of.find(id);
        const auto children_list = (itc != children_of.end()) ? itc->second : vector<string>{};
        cout << "  Children (" << children_list.size() << "):\n";
        if (children_list.empty()) cout << "    <none>\n";
        else {
            for (const auto &cid : children_list) {
                cout << "    " << cid;
                auto itn = id_to_node.find(cid);
                if (itn != id_to_node.end()) cout << "  (" << itn->second->getMessage() << ")";
                cout << "\n";
            }
        }
        cout << "---------------------------------\n";
    }

    // Report merges for nodes with multiple parents
    cout << "\n-- Merge commits (more than one parent) --\n";
    bool any_merge = false;
    for (const auto &pr : parents_of) {
        if (pr.second.size() > 1) {
            any_merge = true;
            cout << "Commit " << pr.first << " has " << pr.second.size() << " parents:\n";
            for (auto &pid : pr.second) cout << "   " << pid << "\n";
        }
    }
    if (!any_merge) cout << "None found.\n";

    // Report branch points nodes with multiple children
    cout << "\n-- Branch points (nodes with more than one child) --\n";
    bool any_branch = false;
    for (const auto &pr : children_of) {
        if (pr.second.size() > 1) {
            any_branch = true;
            cout << "Commit " << pr.first << " has " << pr.second.size() << " children:\n";
            for (auto &cid : pr.second) cout << "   " << cid << "\n";
        }
    }
    if (!any_branch) cout << "None found.\n";

    cout << "\n=== DAG report complete ===\n\n";
}

//------------------------------------------Repository-------------------------------------------------------
class Repository {
private:
    unordered_map<string, Commit*> branches; // branchName -> HEAD commit (in-memory)
    string currentBranch;
    unordered_map<string,string> stagingArea; // filename -> content
    unordered_map<string, Commit*> commits;   // in-memory commits by id
    const string storeFile = "CommitStore.bin";
    // Default user info (can be extended later)
    string defaultUser = "user";
    string defaultEmail = "user@example.com";

public:
    Repository() { currentBranch = ""; }

    void init() {
        branches.clear();
        stagingArea.clear();
        commits.clear();
        Commit* initial = nullptr;
        branches["main"] = initial;
        currentBranch = "main";
        // create empty store file if not exists
        if (!fs::exists(storeFile)) {
            ofstream ofs(storeFile, ios::binary);
        }
        cout << "Repository initialized on branch 'main'\n";
    }

    void addFile(const string& file) {
        if(file == ".") {
            bool anyAdded = false;
            for(auto& p: fs::directory_iterator(fs::current_path())) {
                if(p.is_regular_file()) {
                    ifstream fin(p.path());
                    if(!fin) continue;
                    stringstream ss; ss << fin.rdbuf();
                    stagingArea[p.path().filename().string()] = ss.str();
                    anyAdded = true;
                    cout << "Added '" << p.path().filename().string() << "' to staging area.\n";
                }
            }
            if(!anyAdded) cout << "[Error] No files found to add.\n";
            return;
        }

        if(!fs::exists(file)) {
            cout << "[Error] File '" << file << "' does not exist.\n";
            return;
        }
        ifstream fin(file);
        stringstream ss; ss << fin.rdbuf();
        stagingArea[file] = ss.str();
        cout << "Added '" << file << "' to staging area.\n";
    }

    void commit(const string& msg) {
        if(stagingArea.empty()) {
            cout << "[Error] Staging area empty. Nothing to commit.\n";
            return;
        }

        Commit* parent = branches[currentBranch];
        vector<Commit*> parentVec;
        if(parent) parentVec.push_back(parent);

        // create commit object
        Commit* newCommit = new Commit(defaultUser, defaultEmail, msg, getCurrentDate());
        // set files
        map<string,string> filesMap;
        for(auto &f : stagingArea) filesMap[f.first] = f.second;
        newCommit->setFiles(filesMap);
        // set parent pointer (legacy single-parent)
        if(parent) newCommit->setParent(parent);

        try {
            // write commit to store file (parent field will be written as parent's id if exists)
            string parentRaw = parent ? parent->getId() : string();
            appendCommitWithParentRaw(*newCommit, parentRaw, storeFile);
        } catch (const exception& e) {
            cout << "[Error] Failed to write commit to store: " << e.what() << "\n";
            delete newCommit;
            return;
        }

        // Update in-memory structures
        branches[currentBranch] = newCommit;
        commits[newCommit->getId()] = newCommit;
        stagingArea.clear();
        cout << "Committed changes to branch '" << currentBranch << "' with id: " << newCommit->getId() << endl;
    }

    void createBranch(const string& name) {
        if(branches.find(name) != branches.end()) {
            cout << "[Error] Branch already exists.\n";
            return;
        }
        branches[name] = branches[currentBranch];
        cout << "Created branch '" << name << "'\n";
    }

    void switchBranch(const string& name) {
        if(branches.find(name) == branches.end()) {
            cout << "[Error] Branch does not exist.\n";
            return;
        }
        currentBranch = name;
        cout << "Switched to branch '" << name << "'\n";
    }

    void checkout(const string& commitID) {
        // naive in-memory checkout if loaded
        if(commits.find(commitID) == commits.end()) {
            cout << "[Error] Commit ID not found in memory. You can run 'dag' to load commits from store.\n";
            return;
        }
        branches[currentBranch] = commits[commitID];
        cout << "Checked out commit " << commitID << " on branch '" << currentBranch << "'\n";
    }

    void verifyIntegrity(const string& filename="") {
        Commit* head = branches[currentBranch];
        if(!head) {
            cout << "[Error] No commits in this branch.\n";
            return;
        }

        vector<string> contents;
        if(filename.empty()) {
            for(auto& f: head->getFiles()) contents.push_back(f.second);
        } else {
            auto &files = head->getFiles();
            if(files.find(filename) == files.end()) {
                cout << "[Error] File '" << filename << "' not found in latest commit.\n";
                return;
            }
            contents.push_back(files.at(filename));
        }
        MerkleTree tree(contents);
        string root = tree.getRootHash();
        cout << "Computed merkle root: " << root << "\n";
    }

    void log() {
        Commit* ptr = branches[currentBranch];
        if(!ptr) { cout << "[Info] No commits yet.\n"; return; }
        cout << "Commit history (latest to oldest):\n";
        while(ptr) {
            cout << "ID: " << ptr->getId() << " | Message: " << ptr->getMessage() << endl;
            ptr = ptr->getParent();
        }
    }

    // ----- DAG command: load commit store and print DAG report -----
    void dag() {
        unordered_map<string,string> parent_raw_map;
        auto loaded = loadCommitsFromFile(storeFile, parent_raw_map);
        if (loaded.empty()) {
            cout << "No commits found in store.\n";
            return;
        }

        // update in-memory commits map to allow checkout after dag
        commits.clear();
        for (auto &u : loaded) {
            commits[u->getId()] = u.get();
        }

        

        // build and print DAG report
        buildDAGAndReport(loaded, parent_raw_map);
    }
};

// ---------------------- CLI ----------------------
void printHelp() {
    cout << "\nCommands:\n"
         << "init                  - Initialize repository\n"
         << "add <file> / add .     - Add file or all files\n"
         << "commit <message>       - Commit staged files\n"
         << "branch <name>          - Create new branch\n"
         << "switch <name>          - Switch branch\n"
         << "checkout <commitID>    - Checkout a commit (in-memory, after dag)\n"
         << "verify [filename]      - Verify file or all files (shows merkle root)\n"
         << "log                    - Show commit history\n"
         << "dag                    - Load commit store and print DAG report\n"
         << "help                   - Show this help\n"
         << "exit                   - Exit program\n";
}

int main() {
    Repository repo;
    string cmd;

    cout << "Mini Git-Lite CLI (with DAG report)\nType 'help' to see commands.\n";

    while(true) {
        cout << "> ";
        if(!(cin >> cmd)) break;

        if(cmd == "init") repo.init();
        else if(cmd == "add") {
            string file;
            cin >> file;
            repo.addFile(file);
        }
        else if(cmd == "commit") {
            cin.ignore();
            string msg;
            getline(cin, msg);
            if(msg.empty()) { cout << "[Error] Commit message cannot be empty.\n"; continue; }
            repo.commit(msg);
        }
        else if(cmd == "branch") {
            string name; cin >> name;
            repo.createBranch(name);
        }
        else if(cmd == "switch") {
            string name; cin >> name;
            repo.switchBranch(name);
        }
        else if(cmd == "checkout") {
            string id; cin >> id;
            repo.checkout(id);
        }
        else if(cmd == "verify") {
            string file; getline(cin, file);
            file.erase(0, file.find_first_not_of(' '));
            repo.verifyIntegrity(file);
        }
        else if(cmd == "log") repo.log();
        else if(cmd == "dag") repo.dag();
        else if(cmd == "help") printHelp();
        else if(cmd == "exit") break;
        else cout << "[Error] Unknown command.\n";
    }

    return 0;
}
