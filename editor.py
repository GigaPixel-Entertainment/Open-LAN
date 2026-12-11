import config
import copy
import time
import json

from cryptography.fernet import Fernet
from tui_editor import TuiEditor
import msgpack

editor = TuiEditor()

def readSaveKey():
    saveKey = None
    with open(config.SAVE_KEY, "rb") as f:
        saveKey = f.read()
        f.close()
    return saveKey

saveKey = readSaveKey()
fernet = Fernet(saveKey)

users = []
chats = []
servers = []

def loadUsers():
    if not config.USERS_DIR.exists():
        config.USERS_DIR.mkdir()

    for usr in config.USERS_DIR.iterdir():
        if usr.is_file() and usr.suffix == ".usr":
            with open(usr, "rb") as f:
                userData = msgpack.unpackb(fernet.decrypt(f.read()))
                users.append(userData)
                f.close()

def loadChats():
    if not config.CHATS_DIR.exists():
        config.CHATS_DIR.mkdir()

    for chat in config.CHATS_DIR.iterdir():
        if chat.is_file() and chat.suffix == ".enc":
            try:
                with open(chat, "rb") as f:
                    fileContents = msgpack.unpackb(f.read())
                    metadata = fileContents["meta"]
                    server = metadata["Server"] if "Server" in metadata else -1
                    name = fileContents["Name"]
                    recipients = (fileContents["Recipients"] if "Recipients" in fileContents else [])
                    owner = (fileContents["Owner"] if "Owner" in fileContents else (recipients[0] if len(recipients) > 0 else 0))
                    icon = (fileContents["Icon"] if "Icon" in fileContents else config.EMPTY_IMG)
                    messages = fileContents["messages"]

                    for msg in messages:
                        if not "SYSMSG" in msg:
                            msg["content"] = fernet.decrypt(msg["content"]).decode("utf-16")

                    chats.append({"CID": metadata["CID"], "Type": metadata["Type"], "Server": server, "Time": metadata["Time"] if "Time" in metadata else int(time.time()), "Name": name, "Recipients": recipients, "Owner": owner, "Icon": icon, "messages": messages})
                    f.close()
            except:
                pass

def loadServers():
    if not config.SERVER_DIR.exists():
        config.SERVER_DIR.mkdir()

    for srv in config.SERVER_DIR.iterdir():
        if srv.is_file() and srv.suffix == ".srv":
            with open(srv, "rb") as f:
                serverData = msgpack.unpackb(fernet.decrypt(f.read()))

                if not "Owner" in serverData:
                    serverData["Owner"] = serverData["Users"][0] if len(serverData["Users"]) > 0 else 0

                if "Chats" in serverData:
                    textCategory = {
                        "categoryID": 0,
                        "name": "Text Channels",
                        "Chats": copy.copy(serverData["Chats"])
                    }
                    serverData["Categories"] = [textCategory]
                    serverData.pop("Chats", None)

                for cate in serverData["Categories"]:
                    cate["Chats"] = list(dict.fromkeys(cate["Chats"]))

                if not "AnnouncementChat" in serverData:
                    serverData["AnnouncementChat"] = -1

                if not "BanList" in serverData:
                    serverData["BanList"] = []

                servers.append(serverData)
                f.close()

def saveUsers():
    for usr in users:
        try:
            with open(config.USERS_DIR / f"{usr["USRNAME"]}.usr", "wb") as f:
                packed: bytes | None = msgpack.packb(usr)

                if packed:
                    f.write(fernet.encrypt(packed))

                f.close()
        except:
            pass

def saveChats():
    for chat in chats:
        try:
            chatID = chat["CID"]
            with open(config.CHATS_DIR / f"{chatID}.enc", "wb") as f:
                metadata = {"CID": chatID, "Type": chat["Type"], "Server": chat["Server"] if "Server" in chat else -1, "Time": chat["Time"]}
                messages = []

                for msg in chat["messages"]:
                    messageSaving = copy.deepcopy(msg)

                    if not "SYSMSG" in messageSaving:
                        messageSaving["content"] = fernet.encrypt(messageSaving["content"].encode("utf-16"))

                    messages.append(messageSaving)

                packed: bytes | None = msgpack.packb({"meta":metadata,"Name":chat["Name"],"Recipients": chat["Recipients"] if "Recipients" in chat else [], "Owner": chat["Owner"] if "Owner" in chat else (chat["Recipients"][0] if len(chat["Recipients"]) > 0 else 0), "Icon": chat["Icon"], "messages":messages})

                if packed:
                    f.write(packed)
                f.close()
        except:
            pass

def saveServers():
    for srv in servers:
        try:
            with open(config.SERVER_DIR / f"{srv["SID"]}.srv", "wb") as f:
                packed: bytes | None = msgpack.packb(srv)

                if packed:
                    f.write(fernet.encrypt(packed))
                f.close()
        except:
            pass

whichToLoad = input("[1]: Users, [2]: Chats, [3]: Servers; ")
if whichToLoad == "1":
    loadUsers()
    uids = [usr["UID"] for usr in users]
    uid = input(f"UID [{min(uids)}-{max(uids)}] ")
    for usr in users:
        if str(usr["UID"]) == uid:
            editor.set_text(json.dumps(usr, indent=4))
            editor.edit()
            newUsr = json.loads(editor.get_text())
            users.remove(usr)
            users.append(newUsr)
            break

    save = input("Save? [y/n]: ")
    if save == "y":
        saveUsers()
elif whichToLoad == "2":
    loadChats()
    cids = [chat["CID"] for chat in chats]
    cid = input(f"CID [{min(cids)}-{max(cids)}] ")
    for chat in chats:
        if str(chat["CID"]) == cid:
            editor.set_text(json.dumps(chat, indent=4))
            editor.edit()
            newChat = json.loads(editor.get_text())
            chats.remove(chat)
            chats.append(newChat)
            break

    save = input("Save? [y/n]: ")
    if save == "y":
        saveChats()
elif whichToLoad == "3":
    loadServers()
    sids = [server["SID"] for server in servers]
    sid = input(f"CID [{min(sids)}-{max(sids)}] ")
    for server in servers:
        if str(server["SID"]) == sid:
            editor.set_text(json.dumps(server, indent=4))
            editor.edit()
            newServer = json.loads(editor.get_text())
            servers.remove(server)
            servers.append(newServer)
            break

    save = input("Save? [y/n]: ")
    if save == "y":
        saveServers()
