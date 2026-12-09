from collections.abc import Iterable, Callable
from http import cookies
import traceback
import mimetypes
import logging
import secrets
import pathlib
import asyncio
import random
import base64
import time
import copy
import math
import gzip
import ssl
import io

from websockets.asyncio.server import serve, ServerConnection, Request

from cryptography.hazmat.primitives.ciphers import Cipher, algorithms, modes
from cryptography.hazmat.primitives.asymmetric import ec
from cryptography.hazmat.primitives import serialization
from cryptography.exceptions import InvalidTag
from cryptography.fernet import Fernet
from mutagen.id3 import ID3

import orjson
import bcrypt
import argon2

import config

class WS():
    def __init__(self, validTokens: dict, redirTokens: dict, defaultPfps: list, chats: list, users: list, servers: list, invites: list, fernet: Fernet, resizePfpBytes: Callable) -> None:
        self.VALID_TOKENS: dict = validTokens
        self.SHORT_REDIRECT_TOKENS: dict = redirTokens
        self.DEFAULT_PFPS: list[str] = defaultPfps
        self.chats: list[dict] = chats
        self.users: list[dict] = users
        self.servers: list[dict] = servers
        self.invites: list[dict] = invites
        self.fernet: Fernet = fernet

        self.activeVCs = {}
        self.vcMeta = {}

        self.resizePfpBytes: Callable = resizePfpBytes

        self.PWD_HASHER: argon2.PasswordHasher = argon2.PasswordHasher(
            time_cost=config.PWD_TIME_COST,
            memory_cost=config.PWD_MEM_COST,
            parallelism=config.PWD_PARRALLELISM
        )

        self.WS_CLIENTS: set[ServerConnection] = set()
        self.LOGIN_RATELIMITED_IPS: dict[str, dict] = {}
        self.SIGNUP_RATELIMITED_IPS: list[dict] = []
        self.DUMMY_HASH: str = self.PWD_HASHER.hash("DUMMY_PW")
        self.PRIV_KEY = ec.generate_private_key(ec.SECP256R1())
        self.PUB_KEY = self.PRIV_KEY.public_key().public_bytes(
            encoding=serialization.Encoding.X962,
            format=serialization.PublicFormat.UncompressedPoint
        )
        self.RESET_PWD_TOKENS: list[dict] = []
        self.ONLINE_USR_STATUSES: dict[int, int] = {}

        self.webRequests = {
            "reqServerInfo": self.reqServerInfo,
            "authPing": self.authPing,
            "reqUser": self.reqUser,
            "reqChatMetas": self.reqChatMetas,
            "reqChat": self.reqChat,
            "reqMsg": self.reqMsg,
            "reqUsersList": self.reqUsersList,
            "sendMsg": self.sendMsg,
            "delMsg": self.delMsg,
            "editMsg": self.editMsg,
            "updateDisplayname": self.updateDisplayname,
            "updateBirthday": self.updateBirthday,
            "updatePronoun": self.updatePronoun,
            "updatePfp": self.updatePfp,
            "updateBio": self.updateBio,
            "setBDayVis": self.setBDayVis,
            "userSearch": self.userSearch,
            "friendReq": self.friendReq,
            "cancelFriendReq": self.cancelFriendReq,
            "declineFriendReq": self.declineFriendReq,
            "acceptFriendReq": self.acceptFriendReq,
            "removeFriend": self.removeFriend,
            "blockUsr": self.blockUsr,
            "unblockUsr": self.unblockUsr,
            "createGC": self.createGC,
            "updateGcInfo": self.updateGcInfo,
            "addUsrToChat": self.addUsrToChat,
            "addUsrToServer": self.addUsrToServer,
            "unbanUsrFromServer": self.unbanUsrFromServer,
            "leaveGc": self.leaveGc,
            "rmUsrFromChat": self.rmUsrFromChat,
            "setRead": self.setRead,
            "createServer": self.createServer,
            "reqServerMetas": self.reqServerMetas,
            "reqServer": self.reqServer,
            "newChannel": self.newChannel,
            "newCategory": self.newCategory,
            "acceptInvite": self.acceptInvite,
            "kickUsrFromServer": self.kickUsrFromServer,
            "banUsrFromServer": self.banUsrFromServer,
            "leaveServer": self.leaveServer,
            "checkInviteValid": self.checkInviteValid,
            "transferOwnershipGc": self.transferOwnershipGc,
            "transferOwnershipServer": self.transferOwnershipServer,
            "moveChannel": self.moveChannel,
            "moveCategory": self.moveCategory,
            "editChannelInfo": self.editChannelInfo,
            "deleteChannel": self.deleteChannel,
            "editCategoryInfo": self.editCategoryInfo,
            "deleteCategory": self.deleteCategory,
            "moveServerIcon": self.moveServerIcon,
            "editServerInfo": self.editServerInfo,
            "reqResetPwdToken": self.reqResetPwdToken,
            "resetPwd": self.resetPwd,
            "idleStatusChange": self.idleStatusChange,
            "statusOverride": self.statusOverride,
            "reqAudioInfo": self.reqAudioInfo,
            "joinVC": self.joinVC,
            "leaveVC": self.leaveVC,
            "reqVcState": self.reqVcState,
            "setPref": self.setPref
        }

    def isValidToken(self, authToken: str | None, username=None):
        if authToken is None:
            return False

        if username:
            if username not in self.VALID_TOKENS:
                return False

            if "EXPIRES" in self.VALID_TOKENS[username] and self.VALID_TOKENS[username]["EXPIRES"] < time.time():
                self.VALID_TOKENS.pop(username, None)
                return False

            if "TOKEN" in self.VALID_TOKENS[username] and self.VALID_TOKENS[username]["TOKEN"] == authToken:
                return True
        else:
            for key, value in self.VALID_TOKENS.items():
                if "TOKEN" in value and value["TOKEN"] == authToken:
                    if "EXPIRES" in value and value["EXPIRES"] < time.time():
                        self.VALID_TOKENS.pop(key, None)
                        return False

                    return True

        return False

    def getUsernameFromAuthToken(self, token: str | None) -> str | None:
        for username, tk in self.VALID_TOKENS.items():
            if tk["TOKEN"] == token:
                return username

        return None

    def getUserIdFromAuthToken(self, token: str | None) -> int | None:
        userInfo = self.getUserInfoFromToken(token)

        if userInfo is None:
            return None

        return userInfo["UID"]

    def getUserInfoFromUserId(self, UID: int | None) -> dict | None:
        if UID is None:
            return None

        for user in self.users:
            if user["UID"] == UID:
                return user

        return None

    def getUserInfoFromUsername(self, username: str) -> dict | None:
        for user in self.users:
            if user["USRNAME"] == username:
                return user

        return None

    def getUserInfoFromToken(self, token: str | None) -> dict | None:
        username = self.getUsernameFromAuthToken(token)

        if username is None:
            return None

        return self.getUserInfoFromUsername(username)

    def getUserIdFromUserInfo(self, userInfo: dict | None) -> dict | None:
        if userInfo is None:
            return None

        return userInfo["UID"]

    def getChatFromCID(self, CID: int) -> dict | None:
        for chat in self.chats:
            if chat["CID"] == CID:
                return chat

        return None

    def getServerFromSID(self, SID: int) -> dict | None:
        for server in self.servers:
            if server["SID"] == SID:
                return server

        return None

    def setUserProperty(self, UID: int | None, propertyName: str, value) -> bool:
        if UID is None:
            return False

        usrInfo = self.getUserInfoFromUserId(UID)

        if usrInfo is None:
            return False

        usrInfo[propertyName] = value
        return True

    def tokenInChat(self, token: str | None, CID: int) -> bool:
        if CID < 0 or CID >= len(self.chats):
            return False

        chat = self.getChatFromCID(CID)

        if chat is None:
            return False

        if "Server" in chat and chat["Server"] != -1:
            return self.tokenInServer(token, chat["Server"])

        userInfo = self.getUserInfoFromToken(token)

        if userInfo is None:
            return False

        if not CID in userInfo["Chats"]:
            return False

        return True

    def tokenInServer(self, token: str | None, SID: int) -> bool:
        if SID < 0 or SID >= len(self.servers):
            return False

        server = self.getServerFromSID(SID)

        if server is None:
            return False

        userInfo = self.getUserInfoFromToken(token)

        if userInfo is None:
            return False

        if not SID in userInfo["Servers"]:
            return False

        return True

    def validateUsername(self, username: str):
        return username.replace("_", "").isalnum() and username.isascii() and len(username) >= 3 and len(username) <= 30

    def checkFields(self, obj: dict, fields: list[str]):
        for field in fields:
            if not field in obj:
                return False

        return True

    def resizePfp(self, pfp: str):
        if "," in pfp:
            pfp = pfp.split(",")[1]

        try:
            pfpBytes = base64.b64decode(pfp, validate=True)
            return self.resizePfpBytes(pfpBytes)
        except:
            return random.choice(self.DEFAULT_PFPS)


    def delChat(self, chat: dict):
        chat["messages"] = []
        chat["Name"] = "deleted"
        chat["Icon"] = config.EMPTY_IMG
        chat["Owner"] = -1
        chat["Type"] = ""
        chat["Server"] = -1
        chat["Time"] = 0
        chat["Recipients"] = []

    def delServer(self, server: dict):
        server["Owner"] = -1
        server["Users"] = []
        server["Name"] = "deleted"
        server["Icon"] = config.EMPTY_IMG

        try:
            for cate in server["Categories"]:
                for cht in cate["Chats"]:
                    self.delChat(cht)
        except:
            pass

        server["Categories"] = []
        server["AnnouncementChat"] = -1

    def isInviteValid(self, inviteID: str) -> tuple[bool, dict | None]:
        valid = False
        targetServer = None

        for inv in self.invites:
            if inv["ID"] == inviteID:
                targetServer = self.getServerFromSID(inv["SID"])

                valid = True
                if targetServer is None:
                    valid = False
                elif inv["EXPIRE"] - int(time.time()) < 0:
                    valid = False
                elif not inv["BY"] in targetServer["Users"]:
                    valid = False

                break

        return (valid, targetServer)

    def getChatsInServer(self, server) -> list[int]:
        return [chat for cate in server["Categories"] for chat in cate["Chats"]]

    def getServerSString(self, server):
        sstring = ""
        serverChats = self.getChatsInServer(server)
        serverChats.sort()

        # TODO: Add filtering logic for like roles or stuff

        for chat in serverChats:
            chatInfo = self.getChatFromCID(chat)

            if chatInfo is None:
                continue

            if chatInfo["Type"] != "channel":
                continue

            sstring += str(chat) + ":" + str(len(chatInfo["messages"])-1) + ":"

        return sstring

    def verifyPwd(self, pwd: str, hash: str) -> tuple[bool, str | None]:
        if hash.startswith(("$2a$", "$2b$", "$2y$")):
            if bcrypt.checkpw(pwd.encode("utf-8"), hash.encode("utf-8")):
                newHash = self.PWD_HASHER.hash(pwd)
                return (True, newHash)
            return (False, None)

        try:
            self.PWD_HASHER.verify(hash, pwd)

            if self.PWD_HASHER.check_needs_rehash(hash):
                return (True, self.PWD_HASHER.hash(pwd))

            return (True, None)
        except:
            return (False, None)

    async def setUsrStatus(self, usrID: int, status: int) -> None:
        userInfo = self.getUserInfoFromUserId(usrID)

        if userInfo is None:
            return

        if status == 0 and self.ONLINE_USR_STATUSES.get(usrID, None) is not None:
            self.ONLINE_USR_STATUSES.pop(usrID, 0)

        statusOverride = status

        if status != 0 and "statusOverride" in userInfo:
            if status == 1:
                statusOverride = userInfo["statusOverride"]

            if status == 2:
                statusOverride = userInfo["statusOverride"] if userInfo["statusOverride"] != 1 else 2

            if self.ONLINE_USR_STATUSES.get(usrID, None) == statusOverride:
                return

            self.ONLINE_USR_STATUSES[usrID] = statusOverride

        impactedUIDs = set()

        for chat in userInfo["Chats"]:
            cInfo = self.getChatFromCID(chat)

            if cInfo is None:
                continue

            impactedUIDs.update(cInfo["Recipients"])

        for server in userInfo["Servers"]:
            sInfo = self.getServerFromSID(server)

            if sInfo is None:
                continue

            impactedUIDs.update(sInfo["Users"])

        broadcastClients = []
        for ws in self.WS_CLIENTS:
            uid = getattr(ws, "UID", None)
            if uid is not None and uid in impactedUIDs:
                broadcastClients.append(ws)

        await self.wsBroadcastEncrypted(broadcastClients, {"type": "usrStatusChanged", "UID": usrID, "newStatus": statusOverride})

    async def wsSendEncrypted(self, ws: ServerConnection, data: dict, trackerId: int | None=None):
        if getattr(ws, "secretKey", None) is None:
            return

        if trackerId is not None:
            data["trackerID"] = trackerId

        dataBin = orjson.dumps(data)

        if dataBin is None:
            return

        dataCompressed = gzip.compress(dataBin, config.GZIP_COMPRESSION_LEVEL)

        iv = secrets.token_bytes(12)
        encryptor = Cipher(algorithms.AES256(getattr(ws, "secretKey")), modes.GCM(iv)).encryptor()
        ciphertext = encryptor.update(dataCompressed) + encryptor.finalize() + encryptor.tag

        try:
            await ws.send(orjson.dumps({"encryption":"AES","iv": base64.b64encode(iv).decode("utf-8"),"body":base64.b64encode(ciphertext).decode("utf-8")}), text=True)
        except:
            logging.info("Message send failed! (Probably disconnected)")

    async def wsBroadcastEncrypted(self, clients: Iterable[ServerConnection], data: dict):
        tasks = [self.wsSendEncrypted(client, data) for client in clients]

        if len(tasks) == 0:
            return

        await asyncio.gather(*tasks)

    async def checkAuthTokenEncrypted(self, ws: ServerConnection, authToken: str | None):
        if not self.isValidToken(authToken):
            await self.wsSendEncrypted(ws, {"type":"auth_expired"})
            await ws.close()
            return False
        return True

    async def handleEncryption(self, ws: ServerConnection, msgDecoded: dict):
        clientKey = ec.EllipticCurvePublicKey.from_encoded_point(
            ec.SECP256R1(),
            base64.b64decode(msgDecoded["publicKey"])
        )

        setattr(ws, "secretKey", self.PRIV_KEY.exchange(ec.ECDH(), clientKey))

        await ws.send(orjson.dumps({"type":"encrypt-key-xch", "publicKey": base64.b64encode(self.PUB_KEY).decode("utf-8")}), text=True)

    def decrypt(self, ws: ServerConnection, msgDecoded: dict) -> tuple[dict, int] | tuple[None, None]:
        key = getattr(ws, "secretKey", None)

        if key is None:
            logging.warning("[WS] Encrypted message sent without key!")
            return (None, None)

        if len(key) != 32:
            return (None, None)

        try:
            data = base64.b64decode(msgDecoded["body"])
            iv = base64.b64decode(msgDecoded["iv"])

            if len(data) < 16:
                raise ValueError()

            if len(iv) != 12:
                raise ValueError()

            ciphertext = data[:-16]
            tag = data[-16:]

            decryptor = Cipher(algorithms.AES256(key), modes.GCM(iv, tag)).decryptor()
            decryptedText = decryptor.update(ciphertext) + decryptor.finalize()
            decryptedBody = orjson.loads(decryptedText)

            return (decryptedBody, decryptedBody["trackerID"] if "trackerID" in decryptedBody else None)
        except (InvalidTag, ValueError):
            traceback.print_exc()
            logging.error("Failed to decrypt message!")
            return (None, None)

    async def reqServerInfo(self, ws, decryptedBody, authToken, trackerId):
        await self.wsSendEncrypted(ws, {
            "type":"reqServerInfoSuccess",
            "dev": config.DEV,
            "stage": config.STAGE,
            "ver": config.VER,
            "maxPfpSize": config.MAX_PFP_SIZE,
            "maxIconSize": config.MAX_ICON_SIZE,
            "maxMsgSize": config.MAX_MSG_SIZE,
            "maxEmbedSize": config.MAX_EMBED_SIZE,
            "maxEmbedCount": config.MAX_EMBED_COUNT,
            "maxPronounLength": config.MAX_PRONOUNS_LENGTH,
            "maxBioLength": config.MAX_BIO_LENGTH,
            "vcEnabled": config.VC_ENABLED
            }, trackerId)

    async def authPing(self, ws, decryptedBody, authToken, trackerId):
        await self.wsSendEncrypted(ws, {"type": "authPing"}, trackerId)

    async def reqUser(self, ws, decryptedBody, authToken, trackerId):
        userinfo = self.getUserInfoFromToken(authToken)

        if userinfo is None:
            await self.wsSendEncrypted(ws, {"type":"reqUserFailed", "message": "User not found!"}, trackerId)
            return

        # Maybe we should stop leaking the passwords..?

        userinfoCopy = copy.deepcopy(userinfo)
        userinfoCopy["PWD"] = "[REDACTED]"

        await self.wsSendEncrypted(ws, {
            "type": "reqUserSuccess",
            "status": self.ONLINE_USR_STATUSES.get(userinfo["UID"], 0),
            "user": userinfoCopy
        }, trackerId)

    async def reqChatMetas(self, ws, decryptedBody, authToken, trackerId):
        if not self.checkFields(decryptedBody, ["CIDs"]):
            await self.wsSendEncrypted(ws, {"type": "reqChatMetasFailed", "message": "Request error. Please contact the server owner for help."}, trackerId)
            return

        metaList = []
        for cid in decryptedBody["CIDs"]:
            chat = self.getChatFromCID(cid)

            if chat is None:
                continue

            if not self.tokenInChat(authToken, cid):
                continue

            lastMsg = chat["messages"][-1] if len(chat["messages"]) > 0 else None
            lastRealMsg = None
            for msg in reversed(chat["messages"]):
                if not "SYSMSG" in msg and not "deleted" in msg:
                    lastRealMsg = msg
                    break

            vcMembers = []
            vcStartTime = -1
            if chat["Type"] == "vc" and cid in self.activeVCs and cid in self.vcMeta:
                vcMembers = [getattr(ws2, "UID", None) for ws2 in self.activeVCs[cid]]
                vcStartTime = self.vcMeta[cid]["sTime"]

            metaList.append({
                "CID": chat["CID"],
                "type": chat["Type"],
                "name": chat["Name"],
                "icon": chat["Icon"] if "Icon" in chat else random.choice(self.DEFAULT_PFPS),
                "recipients": chat["Recipients"],
                "numMsgs": len(chat["messages"]),
                "vcMembers": vcMembers,
                "vcStartTime": vcStartTime,
                "Server": chat["Server"] if "Server" in chat else -1,
                "lastMsg": {
                    "time": lastMsg["time"] if lastMsg else chat["Time"],
                    "MSGID": lastMsg["MSGID"] if lastMsg else -1,
                    "content": lastRealMsg["content"] if lastRealMsg else ""
                }
            })

        await self.wsSendEncrypted(ws, {"type":"reqChatMetasSuccess", "metas": metaList}, trackerId)

    async def reqChat(self, ws, decryptedBody, authToken, trackerId):
        if not self.checkFields(decryptedBody, ["CID", "page"]):
            await self.wsSendEncrypted(ws, {"type": "reqChatFailed", "message": "Request error. Please contact the server owner for help."}, trackerId)
            return

        if not self.tokenInChat(authToken, decryptedBody["CID"]):
            await self.wsSendEncrypted(ws, {"type":"reqChatFailed","message": "User not in chat!"}, trackerId)
            return

        chat = self.getChatFromCID(decryptedBody["CID"])

        if chat is None:
            await self.wsSendEncrypted(ws, {"type":"reqChatFailed","message":"Chat not found!"}, trackerId)
            return

        pagedChat = copy.deepcopy(chat)

        if decryptedBody["page"] == 0:
            pagedChat["messages"] = pagedChat["messages"][-100:]
        else:
            pagedChat["messages"] = pagedChat["messages"][-100 * (decryptedBody["page"] + 1):-100 * decryptedBody["page"]]

        vcMembers = []
        if chat["Type"] == "vc" and decryptedBody["CID"] in self.activeVCs:
            vcMembers = [getattr(ws2, "UID", None) for ws2 in self.activeVCs[decryptedBody["CID"]]]

        pagedChat["vcMembers"] = [x for x in vcMembers if x is not None]

        await self.wsSendEncrypted(ws, {"type":"reqChatSuccess", "chat": pagedChat, "numPages": math.ceil(len(chat["messages"]) / 100 + 0.005) - 1}, trackerId)

    async def reqMsg(self, ws, decryptedBody, authToken, trackerId):
        if not self.checkFields(decryptedBody, ["CID", "MSGID"]):
            await self.wsSendEncrypted(ws, {"type": "reqMsgFailed"}, trackerId)
            return

        if not self.tokenInChat(authToken, decryptedBody["CID"]):
            await self.wsSendEncrypted(ws, {"type":"reqMsgFailed"}, trackerId)
            return

        chat = self.getChatFromCID(decryptedBody["CID"])

        if chat is None:
            await self.wsSendEncrypted(ws, {"type":"reqMsgFailed"}, trackerId)
            return

        targetMsg = None
        for msg in chat["messages"]:
            if msg["MSGID"] == decryptedBody["MSGID"]:
                targetMsg = msg
                break

        if targetMsg is None:
            await self.wsSendEncrypted(ws, {"type":"reqMsgFailed"}, trackerId)
            return

        await self.wsSendEncrypted(ws, {"type": "reqMsgSuccess", "msg": targetMsg}, trackerId)

    async def reqUsersList(self, ws, decryptedBody, authToken, trackerId):
        if not self.checkFields(decryptedBody, ["users"]):
            await self.wsSendEncrypted(ws, {"type": "reqUsersListFailed"}, trackerId)
            return

        selfUID = self.getUserIdFromAuthToken(authToken)
        userInfoList = []

        for usr in decryptedBody["users"]:
            userinfo = self.getUserInfoFromUserId(usr)

            if userinfo is not None:
                birthday = None
                if userinfo["BirthdayV"] == "EVERYONE":
                    birthday = userinfo["Birthday"]
                elif userinfo["BirthdayV"] == "FRIENDS":
                    friends = [friend["UID"] for friend in userinfo["Friends"]]
                    birthday = userinfo["Birthday"] if selfUID in friends else None

                userInfoList.append({
                    "username": userinfo["USRNAME"],
                    "UID": userinfo["UID"],
                    "pfp": userinfo["PFP"],
                    "displayname": userinfo["Displayname"],
                    "bio": userinfo["Bio"],
                    "pronouns": userinfo["Pronouns"],
                    "status": self.ONLINE_USR_STATUSES.get(usr, 0),
                    "birthday": birthday
                })

        await self.wsSendEncrypted(ws, {"type":"reqUsersListSuccess", "users":userInfoList}, trackerId)

    async def sendMsg(self, ws, decryptedBody, authToken, trackerId):
        if not self.checkFields(decryptedBody, ["CID", "msg", "embed", "replyTo"]):
            await self.wsSendEncrypted(ws, {"type": "chatUpdateFailed"}, trackerId)
            return

        if not self.tokenInChat(authToken, decryptedBody["CID"]) or len(decryptedBody["msg"]) > config.MAX_MSG_SIZE or len(decryptedBody["embed"]) > config.MAX_EMBED_COUNT:
            await self.wsSendEncrypted(ws, {"type": "chatUpdateFailed"}, trackerId)
            return

        currUID = self.getUserIdFromAuthToken(authToken)

        chat = self.getChatFromCID(decryptedBody["CID"])
        if chat is None:
            await self.wsSendEncrypted(ws, {"type": "chatUpdateFailed"}, trackerId)
            return

        if chat["Type"] == "vc":
            await self.wsSendEncrypted(ws, {"type": "chatUpdateFailed"}, trackerId)
            return

        if chat["Type"] == "dm":
            otherUID = -1
            for rec in chat["Recipients"]:
                if rec != currUID:
                    otherUID = rec
                    break

            if otherUID != -1:
                otherUsr = self.getUserInfoFromUserId(otherUID)

                if otherUsr is None:
                    await self.wsSendEncrypted(ws, {"type": "chatUpdateFailed"}, trackerId)
                    return

                if currUID in otherUsr["Blocked"]:
                    await self.wsSendEncrypted(ws, {"type": "chatUpdateFailed", "reason": "blocked"}, trackerId)
                    return


        embedFilePaths = []
        for embed in decryptedBody["embed"]:
            embedC = embed["contents"]
            embedName: str = embed["filename"].strip()

            if len(embedName) == 0 or len(embedName) > 128:
                embedName = secrets.token_urlsafe(32)

            if "," in embed["contents"]:
                embedC = embed["contents"].split(",")[1]

            embedBytes = base64.b64decode(embedC)
            uuid = ""
            fNameSafe = base64.urlsafe_b64encode(embedName.encode("utf-8")).decode("utf-8")
            fileType = mimetypes.guess_extension(embed["type"], strict=False)

            if fileType is None:
                fileType = ".bin"

            while True:
                uuid = secrets.token_urlsafe(48)

                if (config.CDN_DIR / f"{uuid}.{fNameSafe}{fileType}").exists():
                    continue

                with open(config.CDN_DIR / f"{uuid}.{fNameSafe}{fileType}", "wb") as f:
                    f.write(self.fernet.encrypt(embedBytes))
                    f.close()

                break

            embedFilePaths.append(str((config.CDN_DIR / f"{uuid}.{fNameSafe}{fileType}").resolve().relative_to(config.WEB_DIR)))

        msgObj = {"time": int(time.time()), "content": decryptedBody["msg"], "embed": embedFilePaths, "replyTo": decryptedBody["replyTo"], "UID": self.getUserIdFromAuthToken(authToken), "MSGID": len(chat["messages"])}
        chat["messages"].append(msgObj)

        await self.wsSendEncrypted(ws, {"type": "chatUpdateSuccess"}, trackerId)

        broadcastClients = []
        for client in self.WS_CLIENTS:
            cAuthToken = getattr(client, "authToken", None)

            if cAuthToken is None:
                continue

            if self.tokenInChat(cAuthToken, decryptedBody["CID"]):
                broadcastClients.append(client)

        sstring = ""
        if "Server" in chat and chat["Server"] != -1:
            serverInfo = self.getServerFromSID(chat["Server"])

            if serverInfo is not None:
                sstring = self.getServerSString(serverInfo)

        await self.wsBroadcastEncrypted(broadcastClients, {"type":"newMsg", "CID": chat["CID"], "message": msgObj, "SString": sstring})

    async def delMsg(self, ws, decryptedBody, authToken, trackerId):
        if not self.checkFields(decryptedBody, ["CID", "MSGID"]):
            await self.wsSendEncrypted(ws, {"type": "delMsgFailed"}, trackerId)
            return

        chat = None
        for cht in self.chats:
            if cht["CID"] == decryptedBody["CID"]:
                chat = cht
                break

        if chat is None or not self.tokenInChat(authToken, chat["CID"]):
            await self.wsSendEncrypted(ws, {"type": "delMsgFailed"}, trackerId)
            return

        message = None

        for msg in chat["messages"]:
            if msg["MSGID"] == decryptedBody["MSGID"]:
                message = msg
                break

        if message is None or message["UID"] != self.getUserIdFromAuthToken(authToken):
            await self.wsSendEncrypted(ws, {"type": "delMsgFailed"}, trackerId)
            return

        message["content"] = "[message deleted]"
        message["embed"] = []
        message["deleted"] = True

        await self.wsSendEncrypted(ws, {"type": "delMsgSuccess"}, trackerId)

        broadcastClients = []
        for client in self.WS_CLIENTS:
            cAuthToken = getattr(client, "authToken", None)

            if cAuthToken is None:
                continue

            if self.tokenInChat(cAuthToken, decryptedBody["CID"]):
                broadcastClients.append(client)

        await self.wsBroadcastEncrypted(broadcastClients, {"type": "delMsg", "CID": chat["CID"], "MSGID": message["MSGID"]})

    async def editMsg(self, ws, decryptedBody, authToken, trackerId):
        if not self.checkFields(decryptedBody, ["CID", "MSGID", "new"]):
            await self.wsSendEncrypted(ws, {"type": "editMsgFailed"}, trackerId)
            return

        chat = None
        for cht in self.chats:
            if cht["CID"] == decryptedBody["CID"]:
                chat = cht

        if chat is None or not self.tokenInChat(authToken, chat["CID"]):
            await self.wsSendEncrypted(ws, {"type": "editMsgFailed"}, trackerId)
            return

        message = None
        for msg in chat["messages"]:
            if msg["MSGID"] == decryptedBody["MSGID"]:
                message = msg

        if message is None or message["UID"] != self.getUserIdFromAuthToken(authToken):
            await self.wsSendEncrypted(ws, {"type": "editMsgFailed"}, trackerId)
            return

        message["content"] = decryptedBody["new"].strip()
        message["edited"] = True

        await self.wsSendEncrypted(ws, {"type": "editMsgSuccess"}, trackerId)

        broadcastClients = []
        for client in self.WS_CLIENTS:
            cAuthToken = getattr(client, "authToken", None)

            if cAuthToken is None:
                continue

            if self.tokenInChat(cAuthToken, decryptedBody["CID"]):
                broadcastClients.append(client)

        await self.wsBroadcastEncrypted(broadcastClients, {"type": "editMsg", "CID": chat["CID"], "MSGID": message["MSGID"], "new": message["content"]})

    async def updateDisplayname(self, ws, decryptedBody, authToken, trackerId):
        if not self.checkFields(decryptedBody, ["displayname"]):
            await self.wsSendEncrypted(ws, {"type":"updateDisplaynameFailed"}, trackerId)
            return

        dn = decryptedBody["displayname"].strip()

        if dn == "" or len(dn) > 30:
            await self.wsSendEncrypted(ws, {"type":"updateDisplaynameFailed"}, trackerId)
            return

        if not self.setUserProperty(self.getUserIdFromAuthToken(authToken), "Displayname", dn):
            await self.wsSendEncrypted(ws, {"type":"updateDisplaynameFailed"}, trackerId)
            return

        await self.wsSendEncrypted(ws, {"type":"updateDisplaynameSuccess"}, trackerId)
        await self.wsBroadcastEncrypted(self.WS_CLIENTS, {"type":"updateCachedDisplayname", "UID": self.getUserIdFromAuthToken(authToken), "Displayname": dn})

    async def updateBirthday(self, ws, decryptedBody, authToken, trackerId):
        if not self.checkFields(decryptedBody, ["bd"]):
            await self.wsSendEncrypted(ws, {"type":"updateBirthdayFailed"}, trackerId)
            return

        bDay = decryptedBody["bd"]
        uid = self.getUserIdFromAuthToken(authToken)
        uInfo = self.getUserInfoFromUserId(uid)

        if not self.setUserProperty(uid, "Birthday", bDay):
            await self.wsSendEncrypted(ws, {"type": "updateBirthdayFailed"}, trackerId)
            return

        await self.wsSendEncrypted(ws, {"type": "updateBirthdaySuccess"}, trackerId)

        if uInfo is None:
            return

        if uInfo["BirthdayV"] == "FRIENDS":
            clients = []
            friends = [friend["UID"] for friend in uInfo["Friends"]]

            for ws in self.WS_CLIENTS:
                if getattr(ws, "UID", None) is not None and getattr(ws, "UID", None) in friends:
                    clients.append(ws)

            await self.wsBroadcastEncrypted(clients, {"type": "updateCachedBirthday", "UID": uid, "bDay": bDay})
        elif uInfo["BirthdayV"] == "EVERYONE":
            await self.wsBroadcastEncrypted(self.WS_CLIENTS, {"type": "updateCachedBirthday", "UID": uid, "bDay": bDay})

    async def updatePronoun(self, ws, decryptedBody, authToken, trackerId):
        if not self.checkFields(decryptedBody, ["pronoun"]):
            await self.wsSendEncrypted(ws, {"type":"updatePronounFailed"}, trackerId)
            return

        pronouns = decryptedBody["pronoun"]

        if len(pronouns) > config.MAX_PRONOUNS_LENGTH:
            await self.wsSendEncrypted(ws, {"type":"updatePronounFailed"}, trackerId)
            return

        if not self.setUserProperty(self.getUserIdFromAuthToken(authToken), "Pronouns", pronouns):
            await self.wsSendEncrypted(ws, {"type": "updatePronounFailed"}, trackerId)
            return

        await self.wsSendEncrypted(ws, {"type": "updatePronounSuccess"}, trackerId)
        await self.wsBroadcastEncrypted(self.WS_CLIENTS, {"type": "updateCachedPronouns", "UID": self.getUserIdFromAuthToken(authToken), "Pronouns": pronouns})

    async def updatePfp(self, ws, decryptedBody, authToken, trackerId):
        if not self.checkFields(decryptedBody, ["pfp"]):
            await self.wsSendEncrypted(ws, {"type":"updatePfpFailed"}, trackerId)
            return

        pfp = decryptedBody["pfp"]

        if len(pfp) > config.MAX_PFP_SIZE:
            await self.wsSendEncrypted(ws, {"type":"updatePfpFailed"}, trackerId)
            return

        pfpResized = self.resizePfp(pfp)

        if len(pfpResized) > config.MAX_PFP_SIZE:
            await self.wsSendEncrypted(ws, {"type":"updatePfpFailed"}, trackerId)
            return

        if not self.setUserProperty(self.getUserIdFromAuthToken(authToken), "PFP", pfpResized):
            await self.wsSendEncrypted(ws, {"type": "updatePfpFailed"}, trackerId)
            return

        await self.wsSendEncrypted(ws, {"type": "updatePfpSuccess"}, trackerId)
        await self.wsBroadcastEncrypted(self.WS_CLIENTS, {"type": "updateCachedPfp", "UID": self.getUserIdFromAuthToken(authToken), "PFP": pfpResized})

    async def updateBio(self, ws, decryptedBody, authToken, trackerId):
        if not self.checkFields(decryptedBody, ["bio"]):
            await self.wsSendEncrypted(ws, {"type":"updateBioFailed"}, trackerId)
            return

        bio = decryptedBody["bio"]

        if len(bio) > config.MAX_BIO_LENGTH:
            await self.wsSendEncrypted(ws, {"type":"updateBioFailed"}, trackerId)
            return

        if not self.setUserProperty(self.getUserIdFromAuthToken(authToken), "Bio", bio):
            await self.wsSendEncrypted(ws, {"type": "updateBioFailed"}, trackerId)
            return

        await self.wsSendEncrypted(ws, {"type": "updateBioSuccess"}, trackerId)
        await self.wsBroadcastEncrypted(self.WS_CLIENTS, {"type": "updateCachedBio", "UID": self.getUserIdFromAuthToken(authToken), "Bio": bio})

    async def setBDayVis(self, ws, decryptedBody, authToken, trackerId):
        if not self.checkFields(decryptedBody, ["newVis"]):
            await self.wsSendEncrypted(ws, {"type":"setBDayVisFailed"}, trackerId)
            return

        uid = self.getUserIdFromAuthToken(authToken)
        uInfo = self.getUserInfoFromUserId(uid)

        if not self.setUserProperty(uid, "BirthdayV", decryptedBody["newVis"]):
            await self.wsSendEncrypted(ws, {"type": "setBDayVisFailed"}, trackerId)
            return

        await self.wsSendEncrypted(ws, {"type": "setBDayVisSuccess", "newVis": decryptedBody["newVis"]}, trackerId)

        if uid is None or uInfo is None:
            await self.wsBroadcastEncrypted(self.WS_CLIENTS, {"type": "updateCachedBirthday", "UID": uid, "bDay": None})
            return

        if decryptedBody["newVis"] == "FRIENDS":
            clients = []
            resetClients = []
            friends = [friend["UID"] for friend in uInfo["Friends"]]

            for ws in self.WS_CLIENTS:
                if getattr(ws, "UID", None) is not None and getattr(ws, "UID", None) in friends:
                    clients.append(ws)
                else:
                    resetClients.append(ws)

            await self.wsBroadcastEncrypted(clients, {"type": "updateCachedBirthday", "UID": uid, "bDay": uInfo["Birthday"]})
            await self.wsBroadcastEncrypted(resetClients, {"type": "updateCachedBirthday", "UID": uid, "bDay": None})
        elif decryptedBody["newVis"] == "EVERYONE":
            await self.wsBroadcastEncrypted(self.WS_CLIENTS, {"type": "updateCachedBirthday", "UID": uid, "bDay": uInfo["Birthday"]})
        else:
            await self.wsBroadcastEncrypted(self.WS_CLIENTS, {"type": "updateCachedBirthday", "UID": uid, "bDay": None})

    async def userSearch(self, ws, decryptedBody, authToken, trackerId):
        if not self.checkFields(decryptedBody, ["unameSearch"]):
            await self.wsSendEncrypted(ws, {"type": "userSearchFailed"}, trackerId)
            return

        usernameS = decryptedBody["unameSearch"].strip()

        if not self.validateUsername(usernameS):
            await self.wsSendEncrypted(ws, {"type": "userSearchFailed"}, trackerId)
            return

        results = []
        for usr in self.users:
            if usernameS.lower() in usr["USRNAME"].lower() or usernameS.lower() in usr["Displayname"].lower():
                results.append(usr)

        if len(results) == 0:
            await self.wsSendEncrypted(ws, {"type": "userSearchFailed"}, trackerId)
            return

        final = []

        for res in results:
            final.append({
                "displayname": res["Displayname"],
                "username": res["USRNAME"],
                "pfp": res["PFP"],
                "UID": res["UID"]
            })

        await self.wsSendEncrypted(ws, {
            "type": "userSearchSuccess",
            "results": final
        }, trackerId)

    async def friendReq(self, ws, decryptedBody, authToken, trackerId):
        # TODO: Blocking users & stuff idk

        if not self.checkFields(decryptedBody, ["UID"]):
            await self.wsSendEncrypted(ws, {"type": "friendReqFailed"}, trackerId)
            return

        targetUID = decryptedBody["UID"]
        selfUID = self.getUserIdFromAuthToken(authToken)

        targetInfo = self.getUserInfoFromUserId(targetUID)
        selfInfo = self.getUserInfoFromToken(authToken)

        if targetInfo is None or selfInfo is None:
            await self.wsSendEncrypted(ws, {"type": "friendReqFailed"}, trackerId)
            return

        if targetUID == selfUID:
            await self.wsSendEncrypted(ws, {"type": "friendReqFailed"}, trackerId)
            return

        if targetUID in selfInfo["Blocked"] or selfUID in targetInfo["Blocked"]:
            await self.wsSendEncrypted(ws, {"type": "friendReqFailed", "reason": "blocked"}, trackerId)
            return

        targetFriendReqs = targetInfo["FriendRequests"]
        selfFriendReqs = selfInfo["FriendRequests"]

        alreadyRequested = False
        for req in selfFriendReqs:
            if req["UID"] == targetUID:
                alreadyRequested = True
                break

        if not alreadyRequested:
            for req in targetFriendReqs:
                if req["UID"] == targetUID:
                    alreadyRequested = True
                    break

        if not alreadyRequested:
            for fri in selfInfo["Friends"]:
                if fri["UID"] == targetUID:
                    alreadyRequested = True
                    break

        if not alreadyRequested:
            for fri in targetInfo["Friends"]:
                if fri["UID"] == selfUID:
                    alreadyRequested = True
                    break

        if alreadyRequested:
            await self.wsSendEncrypted(ws, {"type": "friendReqFailed"}, trackerId)
            return

        for usr in self.users:
            if usr["UID"] == targetUID:
                usr["FriendRequests"].append({"UID":selfUID, "type":"incoming"})
                targetFriendReqs = usr["FriendRequests"]

            if usr["UID"] == selfUID:
                usr["FriendRequests"].append({"UID":targetUID, "type":"outgoing"})
                selfFriendReqs = usr["FriendRequests"]

        await self.wsSendEncrypted(ws, {"type": "updateFriendReqs", "friendReqs": selfFriendReqs}, trackerId)

        for ws2 in self.WS_CLIENTS:
            wsUID = getattr(ws2, "UID", None)
            if wsUID is not None and wsUID == targetUID:
                await self.wsSendEncrypted(ws2, {"type": "updateFriendReqs", "friendReqs": targetFriendReqs})
                break

    async def cancelFriendReq(self, ws, decryptedBody, authToken, trackerId):
        if not self.checkFields(decryptedBody, ["UID"]):
            await self.wsSendEncrypted(ws, {"type": "cancelFriendReqFailed"}, trackerId)
            return

        targetUID = decryptedBody["UID"]
        selfUID = self.getUserIdFromAuthToken(authToken)

        targetInfo = self.getUserInfoFromUserId(targetUID)
        selfInfo = self.getUserInfoFromToken(authToken)

        if targetInfo is None or selfInfo is None:
            await self.wsSendEncrypted(ws, {"type": "cancelFriendReqFailed"}, trackerId)
            return

        if targetUID == selfUID:
            await self.wsSendEncrypted(ws, {"type": "cancelFriendReqFailed"}, trackerId)
            return

        targetFriendReqs = targetInfo["FriendRequests"]
        selfFriendReqs = selfInfo["FriendRequests"]

        for usr in self.users:
            if usr["UID"] == targetUID:
                usr["FriendRequests"].remove({"UID":selfUID, "type":"incoming"})
                targetFriendReqs = usr["FriendRequests"]

            if usr["UID"] == selfUID:
                usr["FriendRequests"].remove({"UID":targetUID, "type":"outgoing"})
                selfFriendReqs = usr["FriendRequests"]

        await self.wsSendEncrypted(ws, {"type": "updateFriendReqs", "friendReqs": selfFriendReqs}, trackerId)

        for ws2 in self.WS_CLIENTS:
            wsUID = getattr(ws2, "UID", None)
            if wsUID is not None and wsUID == targetUID:
                await self.wsSendEncrypted(ws2, {"type": "updateFriendReqs", "friendReqs": targetFriendReqs})
                break

    async def declineFriendReq(self, ws, decryptedBody, authToken, trackerId):
        if not self.checkFields(decryptedBody, ["UID"]):
            await self.wsSendEncrypted(ws, {"type": "declineFriendReqFailed"}, trackerId)
            return

        targetUID = decryptedBody["UID"]
        selfUID = self.getUserIdFromAuthToken(authToken)

        targetInfo = self.getUserInfoFromUserId(targetUID)
        selfInfo = self.getUserInfoFromToken(authToken)

        if targetInfo is None or selfInfo is None:
            await self.wsSendEncrypted(ws, {"type": "declineFriendReqFailed"}, trackerId)
            return

        if targetUID == selfUID:
            await self.wsSendEncrypted(ws, {"type": "declineFriendReqFailed"}, trackerId)
            return

        targetFriendReqs = targetInfo["FriendRequests"]
        selfFriendReqs = selfInfo["FriendRequests"]

        for usr in self.users:
            if usr["UID"] == targetUID:
                usr["FriendRequests"].remove({"UID":selfUID, "type":"outgoing"})
                targetFriendReqs = usr["FriendRequests"]

            if usr["UID"] == selfUID:
                usr["FriendRequests"].remove({"UID":targetUID, "type":"incoming"})
                selfFriendReqs = usr["FriendRequests"]

        await self.wsSendEncrypted(ws, {"type": "updateFriendReqs", "friendReqs": selfFriendReqs}, trackerId)

        for ws2 in self.WS_CLIENTS:
            wsUID = getattr(ws2, "UID", None)
            if wsUID is not None and wsUID == targetUID:
                await self.wsSendEncrypted(ws2, {"type": "updateFriendReqs", "friendReqs": targetFriendReqs})
                break

    async def acceptFriendReq(self, ws, decryptedBody, authToken, trackerId):
        if not self.checkFields(decryptedBody, ["UID"]):
            await self.wsSendEncrypted(ws, {"type": "acceptFriendReqFailed"}, trackerId)
            return

        targetUID = decryptedBody["UID"]
        selfUID = self.getUserIdFromAuthToken(authToken)

        targetInfo = self.getUserInfoFromUserId(targetUID)
        selfInfo = self.getUserInfoFromToken(authToken)

        if targetInfo is None or selfInfo is None:
            await self.wsSendEncrypted(ws, {"type": "acceptFriendReqFailed"}, trackerId)
            return

        if targetUID == selfUID:
            await self.wsSendEncrypted(ws, {"type": "acceptFriendReqFailed"}, trackerId)
            return

        if targetUID in selfInfo["Blocked"] or selfUID in targetInfo["Blocked"]:
            await self.wsSendEncrypted(ws, {"type": "acceptFriendReqFailed", "reason": "blocked"}, trackerId)
            return

        targetFriendReqs: list = targetInfo["FriendRequests"]
        selfFriendReqs: list = selfInfo["FriendRequests"]

        alreadyFriends = False
        for fri in selfInfo["Friends"]:
            if fri["UID"] == targetUID:
                alreadyFriends = True
                break

        if not alreadyFriends:
            for fri in targetInfo["Friends"]:
                if fri["UID"] == selfUID:
                    alreadyFriends = True
                    break

        if alreadyFriends:
            await self.wsSendEncrypted(ws, {"type": "acceptFriendReqFailed"}, trackerId)
            return

        if not ({"UID": targetUID, "type": "incoming"} in selfFriendReqs and {"UID": selfUID, "type": "outgoing"} in targetFriendReqs):
            await self.wsSendEncrypted(ws, {"type": "acceptFriendReqFailed"}, trackerId)
            return

        cid = -1
        for cht in self.chats:
            if cht["Type"] == "dm" and selfUID in cht["Recipients"] and targetUID in cht["Recipients"]:
                cid = cht["CID"]
                break

        chatExists = True
        if cid == -1:
            chatExists = False
            cid = len(self.chats)

            self.chats.append({"CID": cid, "Type": "dm", "Name": f"{targetInfo["USRNAME"]} & {selfInfo["USRNAME"]}", "Recipients": [selfUID, targetUID], "Server": -1, "Icon": random.choice(self.DEFAULT_PFPS), "Time": int(time.time()), "messages": []})

        for usr in self.users:
            if usr["UID"] == targetUID:
                usr["FriendRequests"].remove({"UID": selfUID, "type": "outgoing"})
                usr["Friends"].append({"UID": selfUID, "CID": cid, "timestamp": int(time.time())})
                if not chatExists:
                    usr["Chats"].append(cid)
                    usr["ReadMsgs"][str(cid)] = 0

            if usr["UID"] == selfUID:
                usr["FriendRequests"].remove({"UID": targetUID, "type": "incoming"})
                usr["Friends"].append({"UID": targetUID, "CID": cid, "timestamp": int(time.time())})
                if not chatExists:
                    usr["Chats"].append(cid)
                    usr["ReadMsgs"][str(cid)] = 0

        await self.wsSendEncrypted(ws, {"type": "updateFriends", "friendReqs": selfFriendReqs, "friends": selfInfo["Friends"], "chats": selfInfo["Chats"]}, trackerId)

        for ws2 in self.WS_CLIENTS:
            wsUID = getattr(ws2, "UID", None)
            if wsUID is not None and wsUID == targetUID:
                await self.wsSendEncrypted(ws2, {"type": "updateFriends", "friendReqs": targetFriendReqs, "friends": targetInfo["Friends"], "chats": targetInfo["Chats"]})
                break

    async def removeFriend(self, ws, decryptedBody, authToken, trackerId):
        if not self.checkFields(decryptedBody, ["UID"]):
            await self.wsSendEncrypted(ws, {"type": "removeFriendFailed"}, trackerId)
            return

        targetUID = decryptedBody["UID"]
        selfUID = self.getUserIdFromAuthToken(authToken)

        targetInfo = self.getUserInfoFromUserId(targetUID)
        selfInfo = self.getUserInfoFromToken(authToken)

        if targetInfo is None or selfInfo is None:
            await self.wsSendEncrypted(ws, {"type": "removeFriendFailed"}, trackerId)
            return

        if targetUID == selfUID:
            await self.wsSendEncrypted(ws, {"type": "removeFriendFailed"}, trackerId)
            return

        targetFriendReqs: list = targetInfo["FriendRequests"]
        selfFriendReqs: list = selfInfo["FriendRequests"]

        isFriends = False
        for fri in selfInfo["Friends"]:
            if fri["UID"] == targetUID:
                isFriends = True
                break

        if not isFriends:
            for fri in targetInfo["Friends"]:
                if fri["UID"] == selfUID:
                    isFriends = True
                    break

        if not isFriends:
            await self.wsSendEncrypted(ws, {"type": "removeFriendFailed"}, trackerId)
            return

        for usr in self.users:
            if usr["UID"] == targetUID:
                for fri in usr["Friends"][:]:
                    if fri.get("UID") == selfUID:
                        usr["Friends"].remove(fri)
                        break

            if usr["UID"] == selfUID:
                for fri in usr["Friends"][:]:
                    if fri.get("UID") == targetUID:
                        usr["Friends"].remove(fri)
                        break

        await self.wsSendEncrypted(ws, {"type": "updateFriends", "friendReqs": selfFriendReqs, "friends": selfInfo["Friends"], "chats": selfInfo["Chats"]}, trackerId)

        for ws2 in self.WS_CLIENTS:
            wsUID = getattr(ws2, "UID", None)
            if wsUID is not None and wsUID == targetUID:
                await self.wsSendEncrypted(ws2, {"type": "updateFriends", "friendReqs": targetFriendReqs, "friends": targetInfo["Friends"], "chats": targetInfo["Chats"]})
                break

    async def blockUsr(self, ws, decryptedBody, authToken, trackerId):
        if not self.checkFields(decryptedBody, ["targetUID"]):
            await self.wsSendEncrypted(ws, {"type": "blockUsrFailed"}, trackerId)
            return

        selfInfo = self.getUserInfoFromToken(authToken)

        if selfInfo is None:
            await self.wsSendEncrypted(ws, {"type": "blockUsrFailed"}, trackerId)
            return

        for fri in selfInfo["Friends"]:
            if fri["UID"] == decryptedBody["targetUID"]:
                await self.wsSendEncrypted(ws, {"type": "blockUsrFailed"}, trackerId)
                return

        if decryptedBody["targetUID"] in selfInfo["Blocked"]:
            await self.wsSendEncrypted(ws, {"type": "blockUsrFailed"}, trackerId)
            return

        selfInfo["Blocked"].append(decryptedBody["targetUID"])

        await self.wsSendEncrypted(ws, {"type": "updateBlocked", "blocked": selfInfo["Blocked"]}, trackerId)

    async def unblockUsr(self, ws, decryptedBody, authToken, trackerId):
        if not self.checkFields(decryptedBody, ["targetUID"]):
            await self.wsSendEncrypted(ws, {"type": "unblockUsrFailed"}, trackerId)
            return

        selfInfo = self.getUserInfoFromToken(authToken)

        if selfInfo is None:
            await self.wsSendEncrypted(ws, {"type": "blockUsrFailed"}, trackerId)
            return

        if decryptedBody["targetUID"] in selfInfo["Blocked"]:
            selfInfo["Blocked"].remove(decryptedBody["targetUID"])

        await self.wsSendEncrypted(ws, {"type": "updateBlocked", "blocked": selfInfo["Blocked"]}, trackerId)

    async def createGC(self, ws, decryptedBody, authToken, trackerId):
        if not self.checkFields(decryptedBody, ["include"]):
            await self.wsSendEncrypted(ws, {"type": "createGCFailed"}, trackerId)
            return

        selfUID = self.getUserIdFromAuthToken(authToken)

        if selfUID is None:
            await self.wsSendEncrypted(ws, {"type": "createGCFailed"}, trackerId)
            return

        selfInfo = self.getUserInfoFromUserId(selfUID)

        if selfInfo is None:
            await self.wsSendEncrypted(ws, {"type": "createGCFailed"}, trackerId)
            return

        friendsList: list[int] = [friend["UID"] for friend in selfInfo["Friends"]]

        success = True
        for usr in decryptedBody["include"]:
            if not usr in friendsList:
                success = False
                break

        if not success:
            await self.wsSendEncrypted(ws, {"type": "createGCFailed"}, trackerId)
            return

        included = [selfUID] + decryptedBody["include"]

        cid = len(self.chats)
        chatName = ""
        success = True
        for usr in included:
            uInfo = self.getUserInfoFromUserId(usr)

            if uInfo is None:
                success = False
                break

            chatName += uInfo["Displayname"] + ", "
            uInfo["Chats"].append(cid)
            uInfo["ReadMsgs"][str(cid)] = 0

        if not success:
            await self.wsSendEncrypted(ws, {"type": "createGCFailed"}, trackerId)
            return

        chatName = chatName[:-2]

        if len(chatName) > 100:
            chatName = f"{len(included)} people"

        self.chats.append({"CID": cid, "Type": "gc", "Name": chatName, "Recipients": included, "Owner": selfUID, "Icon": random.choice(self.DEFAULT_PFPS), "Time": int(time.time()), "messages": []})

        for ws2 in self.WS_CLIENTS:
            wsUID = getattr(ws2, "UID", None)
            targetInfo = self.getUserInfoFromUserId(wsUID)

            if wsUID is not None and targetInfo is not None and wsUID in included:
                await self.wsSendEncrypted(ws2, {"type": "newChat", "chats": targetInfo["Chats"]})

    async def updateGcInfo(self, ws, decryptedBody, authToken, trackerId):
        if not self.checkFields(decryptedBody, ["CID", "icon", "name"]):
            await self.wsSendEncrypted(ws, {"type": "updateGcInfoFailed"}, trackerId)
            return

        if not self.tokenInChat(authToken, decryptedBody["CID"]):
            await self.wsSendEncrypted(ws, {"type": "updateGcInfoFailed"}, trackerId)
            return

        uid = self.getUserIdFromAuthToken(authToken)
        newChatName = decryptedBody["name"].strip()
        chat = self.getChatFromCID(decryptedBody["CID"])

        if chat is None or uid is None:
            await self.wsSendEncrypted(ws, {"type": "updateGcInfoFailed"}, trackerId)
            return

        if len(decryptedBody["icon"]) > config.MAX_ICON_SIZE:
            await self.wsSendEncrypted(ws, {"type":"updateGcInfoFailed"}, trackerId)
            return

        iconB64 = self.resizePfp(decryptedBody["icon"])

        if len(iconB64) > config.MAX_ICON_SIZE:
            await self.wsSendEncrypted(ws, {"type":"updateGcInfoFailed"}, trackerId)
            return

        isChanged = True
        if iconB64 == chat["Icon"] and newChatName == chat["Name"]:
            isChanged = False

        chat["Icon"] = iconB64

        if len(newChatName) <= 100 and len(newChatName) > 0:
            chat["Name"] = newChatName

        if isChanged:
            chat["messages"].append({
                "SYSMSG": True,
                "MSGID": len(chat["messages"]),
                "TYPE": "editGcInfo",
                "TARGET": uid,
                "time": int(time.time())
            })

        targetWS = []
        for ws2 in self.WS_CLIENTS:
            wsUID = getattr(ws2, "UID", None)
            targetInfo = self.getUserInfoFromUserId(wsUID)

            if wsUID is not None and targetInfo is not None and decryptedBody["CID"] in targetInfo["Chats"]:
                targetWS.append(ws2)

        await self.wsBroadcastEncrypted(targetWS, {"type": "metaChatUpdate", "chat": chat})

    async def addUsrToChat(self, ws, decryptedBody, authToken, trackerId):
        if not self.checkFields(decryptedBody, ["CID", "users"]):
            await self.wsSendEncrypted(ws, {"type": "addUsrFailed"}, trackerId)
            return

        if not self.tokenInChat(authToken, decryptedBody["CID"]):
            await self.wsSendEncrypted(ws, {"type": "addUsrFailed"}, trackerId)
            return

        selfInfo = self.getUserInfoFromToken(authToken)
        uid = self.getUserIdFromUserInfo(selfInfo)
        chat = self.getChatFromCID(decryptedBody["CID"])

        if chat is None or uid is None or selfInfo is None:
            await self.wsSendEncrypted(ws, {"type": "addUsrFailed"}, trackerId)
            return

        if chat["Type"] != "gc":
            await self.wsSendEncrypted(ws, {"type": "addUsrFailed"}, trackerId)
            return

        friendsList: list[int] = [friend["UID"] for friend in selfInfo["Friends"]]

        success = True
        for usr in decryptedBody["users"]:
            if not usr in friendsList:
                success = False
                break

        if not success:
            await self.wsSendEncrypted(ws, {"type": "addUsrFailed"}, trackerId)
            return

        for usr in decryptedBody["users"]:
            usrInfo = self.getUserInfoFromUserId(usr)

            if usrInfo is None or decryptedBody["CID"] in usrInfo["Chats"]:
                continue

            usrInfo["Chats"].append(decryptedBody["CID"])
            chat["Recipients"].append(usr)

        chat["messages"].append({
            "SYSMSG": True,
            "MSGID": len(chat["messages"]),
            "TYPE": "addUsrToGc",
            "TARGET": uid,
            "TARGETS": decryptedBody["users"],
            "time": int(time.time())
        })

        await self.wsSendEncrypted(ws, {
            "type": "addUsrSuccess"
        }, trackerId)

        targetWS = []
        for ws2 in self.WS_CLIENTS:
            wsUID = getattr(ws2, "UID", None)
            targetInfo = self.getUserInfoFromUserId(wsUID)

            if wsUID is not None and targetInfo is not None:
                if wsUID in decryptedBody["users"]:
                    await self.wsSendEncrypted(ws2, {"type": "newChat", "chats": targetInfo["Chats"]})

                if decryptedBody["CID"] in targetInfo["Chats"]:
                    targetWS.append(ws2)

        await self.wsBroadcastEncrypted(targetWS, {"type": "metaChatUpdate", "chat": chat})

    async def addUsrToServer(self, ws, decryptedBody, authToken, trackerId):
        if not self.checkFields(decryptedBody, ["SID", "users"]):
            await self.wsSendEncrypted(ws, {"type": "addUsrServerFailed"}, trackerId)
            return

        if not self.tokenInServer(authToken, decryptedBody["SID"]):
            await self.wsSendEncrypted(ws, {"type": "addUsrServerFailed"}, trackerId)
            return

        selfInfo = self.getUserInfoFromToken(authToken)
        uid = self.getUserIdFromUserInfo(selfInfo)
        server = self.getServerFromSID(decryptedBody["SID"])

        if server is None or uid is None or selfInfo is None:
            await self.wsSendEncrypted(ws, {"type": "addUsrServerFailed"}, trackerId)
            return

        if uid != server["Owner"]:
            await self.wsSendEncrypted(ws, {"type": "addUsrServerFailed"}, trackerId)
            return

        friendsList: list[int] = [friend["UID"] for friend in selfInfo["Friends"]]

        success = True
        for usr in decryptedBody["users"]:
            if not usr in friendsList:
                success = False
                break

        if not success:
            await self.wsSendEncrypted(ws, {"type": "addUsrServerFailed"}, trackerId)
            return

        for usr in decryptedBody["users"]:
            for cht in selfInfo["Chats"]:
                chat = self.getChatFromCID(cht)

                if chat is not None and chat["Type"] == "dm" and usr in chat["Recipients"] and uid in chat["Recipients"]:
                    inviteId = None
                    while inviteId is None or any(d.get("ID") == inviteId for d in self.invites):
                        inviteId = secrets.token_urlsafe(256)

                    self.invites.append({"ID": inviteId, "SID": server["SID"], "BY": uid, "TO": usr, "CREATED": int(time.time()), "EXPIRE": int(time.time()) + config.INVITE_EXPIRE_TIME})

                    msgObj = {
                        "SYSMSG": True,
                        "MSGID": len(chat["messages"]),
                        "TYPE": "serverInvite",
                        "TARGET": server["SID"],
                        "ID": inviteId,
                        "SELF": uid,
                        "time": int(time.time()),
                        "expire": int(time.time()) + config.INVITE_EXPIRE_TIME
                    }

                    chat["messages"].append(msgObj)

                    for ws2 in self.WS_CLIENTS:
                        wsUID = getattr(ws2, "UID", None)

                        if wsUID is not None and wsUID == usr:
                            await self.wsSendEncrypted(ws2, {"type": "newMsg", "CID": cht, "message": msgObj})
                            break

                    await self.wsSendEncrypted(ws, {"type": "newMsg", "CID": cht, "message": msgObj})
                    break

        await self.wsSendEncrypted(ws, {"type": "addUsrServerSuccess"}, trackerId)

    async def unbanUsrFromServer(self, ws, decryptedBody, authToken, trackerId):
        if not self.checkFields(decryptedBody, ["SID", "UID"]):
            await self.wsSendEncrypted(ws, {"type": "unbanUsrFromServerFailed"}, trackerId)
            return

        if not self.tokenInServer(authToken, decryptedBody["SID"]):
            await self.wsSendEncrypted(ws, {"type": "unbanUsrFromServerFailed"}, trackerId)
            return

        selfInfo = self.getUserInfoFromToken(authToken)
        uid = self.getUserIdFromUserInfo(selfInfo)
        server = self.getServerFromSID(decryptedBody["SID"])

        if server is None or uid is None or selfInfo is None:
            await self.wsSendEncrypted(ws, {"type": "unbanUsrFromServerFailed"}, trackerId)
            return

        if uid != server["Owner"]:
            await self.wsSendEncrypted(ws, {"type": "unbanUsrFromServerFailed"}, trackerId)
            return

        if decryptedBody["UID"] in server["BanList"]:
            server["BanList"].remove(decryptedBody["UID"])

        await self.wsSendEncrypted(ws, {"type": "unbanUsrFromServerSuccess"}, trackerId)

        banMods = []
        for ws2 in self.WS_CLIENTS:
            wsUID = getattr(ws2, "UID", None)

            if wsUID is not None:
                if wsUID == uid: # TODO: Add mods that have ban perms
                    banMods.append(ws2)
        await self.wsBroadcastEncrypted(banMods, {"type": "banlistUpdate", "SID": server["SID"], "list": server["BanList"]})

    async def leaveGc(self, ws, decryptedBody, authToken, trackerId):
        if not self.checkFields(decryptedBody, ["CID"]):
            await self.wsSendEncrypted(ws, {"type": "leaveGcFailed"}, trackerId)
            return

        uid = self.getUserIdFromAuthToken(authToken)
        cid = decryptedBody["CID"]
        usrInfo = self.getUserInfoFromUserId(uid)
        chat = self.getChatFromCID(cid)

        if uid is None or usrInfo is None or chat is None:
            await self.wsSendEncrypted(ws, {"type": "leaveGcFailed"}, trackerId)
            return

        if chat["Type"] != "gc":
            await self.wsSendEncrypted(ws, {"type": "leaveGcFailed"}, trackerId)
            return

        failed = False
        try:
            usrInfo["Chats"].remove(cid)
            chat["Recipients"].remove(uid)
        except:
            failed = True
            traceback.print_exc()
            logging.warning("Failed to remove user from chat! UID: %i, CID: %i", uid, cid)

        if failed:
            await self.wsSendEncrypted(ws, {"type": "leaveGcFailed"}, trackerId)
            return

        await self.wsSendEncrypted(ws, {"type": "chatGone", "chats": usrInfo["Chats"]}, trackerId)

        if uid == chat["Owner"] and len(chat["Recipients"]) > 0:
            chat["Owner"] = chat["Recipients"][0]

        if len(chat["Recipients"]) == 0:
            self.delChat(chat)
            return

        chat["messages"].append({
            "SYSMSG": True,
            "MSGID": len(chat["messages"]),
            "TYPE": "usrLeaveGc",
            "TARGET": uid,
            "time": int(time.time())
        })

        targetWS = []
        for ws2 in self.WS_CLIENTS:
            wsUID = getattr(ws2, "UID", None)
            targetInfo = self.getUserInfoFromUserId(wsUID)

            if wsUID is not None and targetInfo is not None and cid in targetInfo["Chats"]:
                targetWS.append(ws2)

        await self.wsBroadcastEncrypted(targetWS, {"type": "metaChatUpdate", "chat": chat})

    async def rmUsrFromChat(self, ws, decryptedBody, authToken, trackerId):
        if not self.checkFields(decryptedBody, ["CID", "UID"]):
            await self.wsSendEncrypted(ws, {"type": "rmUsrFailed"}, trackerId)
            return

        targetUID = decryptedBody["UID"]
        targetInfo = self.getUserInfoFromUserId(targetUID)
        cid = decryptedBody["CID"]
        chat = self.getChatFromCID(cid)
        selfUID = self.getUserIdFromAuthToken(authToken)

        if targetInfo is None or chat is None:
            await self.wsSendEncrypted(ws, {"type": "rmUsrFailed"}, trackerId)
            return

        if chat["Owner"] != selfUID or chat["Owner"] == targetUID:
            await self.wsSendEncrypted(ws, {"type": "rmUsrFailed"}, trackerId)
            return

        if chat["Type"] != "gc":
            await self.wsSendEncrypted(ws, {"type": "rmUsrFailed"}, trackerId)
            return

        failed = False
        try:
            targetInfo["Chats"].remove(cid)
            chat["Recipients"].remove(targetUID)
        except:
            failed = True
            traceback.print_exc()
            logging.warning("Failed to remove user from chat! UID: %i, CID: %i", targetUID, cid)

        if failed:
            await self.wsSendEncrypted(ws, {"type": "rmUsrFailed"}, trackerId)
            return

        chat["messages"].append({
            "SYSMSG": True,
            "MSGID": len(chat["messages"]),
            "TYPE": "usrRemovedGc",
            "TARGET": selfUID,
            "TARGET2": targetUID,
            "time": int(time.time())
        })

        targetWS = []
        for ws2 in self.WS_CLIENTS:
            wsUID = getattr(ws2, "UID", None)
            targetInfo = self.getUserInfoFromUserId(wsUID)

            if wsUID is not None and targetInfo is not None:
                if cid in targetInfo["Chats"]:
                    targetWS.append(ws2)

                if wsUID == targetUID:
                    await self.wsSendEncrypted(ws2, {"type": "chatGone", "chats": targetInfo["Chats"]}, trackerId)

        await self.wsBroadcastEncrypted(targetWS, {"type": "metaChatUpdate", "chat": chat})

    async def setRead(self, ws, decryptedBody, authToken, trackerId):
        if not self.checkFields(decryptedBody, ["CID", "MSGID"]):
            await self.wsSendEncrypted(ws, {"type": "setReadFailed"}, trackerId)
            return

        usrInfo = self.getUserInfoFromToken(authToken)

        if usrInfo is None:
            await self.wsSendEncrypted(ws, {"type": "setReadFailed"}, trackerId)
            return

        usrInfo["ReadMsgs"][str(decryptedBody["CID"])] = decryptedBody["MSGID"]

        await self.wsSendEncrypted(ws, {
            "type": "setReadSuccess",
            "readMsgs": usrInfo["ReadMsgs"]
        }, trackerId)

    async def createServer(self, ws, decryptedBody, authToken, trackerId):
        if not self.checkFields(decryptedBody, ["icon", "name"]):
            await self.wsSendEncrypted(ws, {"type": "createServerFailed"}, trackerId)
            return

        if len(decryptedBody["icon"]) > config.MAX_ICON_SIZE:
            await self.wsSendEncrypted(ws, {"type":"createServerFailed"}, trackerId)
            return

        iconB64 = self.resizePfp(decryptedBody["icon"])

        if len(iconB64) > config.MAX_ICON_SIZE:
            await self.wsSendEncrypted(ws, {"type":"createServerFailed"}, trackerId)
            return

        selfInfo = self.getUserInfoFromToken(authToken)

        if selfInfo is None:
            await self.wsSendEncrypted(ws, {"type": "createServerFailed"}, trackerId)
            return

        selfUID = selfInfo["UID"]

        sid = len(self.servers)
        cid = len(self.chats)
        genChat = {"CID": cid, "Type": "channel", "Server": sid, "Name": "general", "Recipients": [], "Owner": selfUID, "Icon": config.EMPTY_IMG, "Time": int(time.time()), "messages": []}
        textCategory = {
            "categoryID": 0,
            "name": "Text Channels",
            "Chats": [cid]
        }
        serverDict = {
            "SID": sid,
            "Owner": selfUID,
            "Users": [selfUID],
            "Categories": [textCategory],
            "BanList": [],
            "AnnouncementChat": cid,
            "Icon": iconB64
        }

        serverName = decryptedBody["name"].strip()
        if len(serverName) == 0 or len(serverName) > 100:
            serverDict["Name"] = f"{self.getUsernameFromAuthToken(authToken)}'s Server"
        else:
            serverDict["Name"] = serverName

        self.servers.append(serverDict)
        self.chats.append(genChat)
        selfInfo["Servers"].append(sid)

        await self.wsSendEncrypted(ws, {
            "type": "updateServers",
            "servers": selfInfo["Servers"]
        }, trackerId)

    async def reqServerMetas(self, ws, decryptedBody, authToken, trackerId):
        if not self.checkFields(decryptedBody, ["SIDs"]):
            await self.wsSendEncrypted(ws, {"type": "reqServerMetasFailed"}, trackerId)
            return

        selfInfo = self.getUserInfoFromToken(authToken)

        if selfInfo is None:
            await self.wsSendEncrypted(ws, {"type": "reqServerMetasFailed"}, trackerId)
            return

        metaList = []
        for srv in decryptedBody["SIDs"]:
            server = self.getServerFromSID(srv)

            if not server:
                continue

            chats = self.getChatsInServer(server)

            vcMembers = []
            for chat in chats:
                if chat in self.activeVCs:
                    for ws2 in self.activeVCs[chat]:
                        uid = getattr(ws2, "UID", None)

                        if uid is not None:
                            vcMembers.append(uid)

            sstring = self.getServerSString(server)

            metaList.append({
                "SID": server["SID"],
                "icon": server["Icon"],
                "name": server["Name"],
                "vcMembers": vcMembers,
                "SString": sstring
            })

        await self.wsSendEncrypted(ws, {
            "type": "reqServerMetasSuccess",
            "metas": metaList
        }, trackerId)

    async def reqServer(self, ws, decryptedBody, authToken, trackerId):
        if not self.checkFields(decryptedBody, ["SID"]):
            await self.wsSendEncrypted(ws, {"type": "reqServerFailed"}, trackerId)
            return


        if not self.tokenInServer(authToken, decryptedBody["SID"]):
            await self.wsSendEncrypted(ws, {"type": "reqServerFailed"}, trackerId)
            return

        uid = self.getUserIdFromAuthToken(authToken)

        if uid is None:
            await self.wsSendEncrypted(ws, {"type": "reqServerFailed"}, trackerId)
            return

        server = self.getServerFromSID(decryptedBody["SID"])

        if not server:
            await self.wsSendEncrypted(ws, {"type": "reqServerFailed"}, trackerId)
            return

        serverCache = server
        if server["Owner"] != uid: # TODO: again, special cases for mods
            serverCache = copy.deepcopy(server)
            serverCache["AnnouncementChat"] = -1
            serverCache["BanList"] = []

        await self.wsSendEncrypted(ws, {
            "type": "reqServerSuccess",
            "server": serverCache
        }, trackerId)

    async def newChannel(self, ws, decryptedBody, authToken, trackerId):
        if not self.checkFields(decryptedBody, ["SID", "categoryID", "name"]):
            await self.wsSendEncrypted(ws, {"type": "newChannelFailed"}, trackerId)
            return

        if not self.tokenInServer(authToken, decryptedBody["SID"]):
            await self.wsSendEncrypted(ws, {"type": "newChannelFailed"}, trackerId)
            return

        server = self.getServerFromSID(decryptedBody["SID"])
        userId = self.getUserIdFromAuthToken(authToken)

        if server is None or userId is None or userId != server["Owner"]:
            await self.wsSendEncrypted(ws, {"type": "newChannelFailed"}, trackerId)
            return

        category = None
        for cate in server["Categories"]:
            if cate["categoryID"] == decryptedBody["categoryID"]:
                category = cate
                break

        if category is None:
            await self.wsSendEncrypted(ws, {"type": "newChannelFailed"}, trackerId)
            return

        channelName = decryptedBody["name"].strip()
        channelType = decryptedBody["channelType"]

        if len(channelName) == 0 or len(channelName) > 100:
            channelName = "New Channel"

        if channelType not in ("channel", "vc"):
            await self.wsSendEncrypted(ws, {"type": "newChannelFailed"}, trackerId)
            return

        if channelType == "vc" and not config.VC_ENABLED:
            await self.wsSendEncrypted(ws, {"type": "newChannelFailed"}, trackerId)
            return

        cid = len(self.chats)
        channel = {"CID": cid, "Type": channelType, "Server": decryptedBody["SID"], "Name": channelName, "Recipients": [], "Owner": server["Owner"], "Icon": config.EMPTY_IMG, "Time": int(time.time()), "messages": []}
        self.chats.append(channel)
        category["Chats"].append(cid)

        await self.wsSendEncrypted(ws, {"type": "newChannelSuccess"}, trackerId)

        targetWS = []
        for ws2 in self.WS_CLIENTS:
            wsUID = getattr(ws2, "UID", None)
            targetInfo = self.getUserInfoFromUserId(wsUID)

            if wsUID is not None and targetInfo is not None and decryptedBody["SID"] in targetInfo["Servers"]:
                targetWS.append(ws2)

        await self.wsBroadcastEncrypted(targetWS, {"type": "serverContentUpdate", "SID": server["SID"], "categories": server["Categories"]})

    async def newCategory(self, ws, decryptedBody, authToken, trackerId):
        if not self.checkFields(decryptedBody, ["SID", "name"]):
            await self.wsSendEncrypted(ws, {"type": "newCategoryFailed"}, trackerId)
            return

        if not self.tokenInServer(authToken, decryptedBody["SID"]):
            await self.wsSendEncrypted(ws, {"type": "newCategoryFailed"}, trackerId)
            return

        server = self.getServerFromSID(decryptedBody["SID"])

        if server is None:
            await self.wsSendEncrypted(ws, {"type": "newCategoryFailed"}, trackerId)
            return

        userId = self.getUserIdFromAuthToken(authToken)

        if userId is None or not userId == server["Owner"]:
            await self.wsSendEncrypted(ws, {"type": "newCategoryFailed"}, trackerId)
            return

        categoryName = decryptedBody["name"].strip()

        if len(categoryName) == 0 or len(categoryName) > 100:
            categoryName = "New Category"

        category = {"categoryID": len(server["Categories"]), "name": categoryName, "Chats": []}
        server["Categories"].append(category)

        await self.wsSendEncrypted(ws, {"type": "newCategorySuccess"}, trackerId)

        targetWS = []
        for ws2 in self.WS_CLIENTS:
            wsUID = getattr(ws2, "UID", None)
            targetInfo = self.getUserInfoFromUserId(wsUID)

            if wsUID is not None and targetInfo is not None and decryptedBody["SID"] in targetInfo["Servers"]:
                targetWS.append(ws2)

        await self.wsBroadcastEncrypted(targetWS, {"type": "serverContentUpdate", "SID": server["SID"], "categories": server["Categories"]})

    async def acceptInvite(self, ws, decryptedBody, authToken, trackerId):
        if not self.checkFields(decryptedBody, ["inviteID"]):
            await self.wsSendEncrypted(ws, {"type": "acceptInviteFailed"}, trackerId)
            return

        uInfo = self.getUserInfoFromToken(authToken)
        uid = self.getUserIdFromUserInfo(uInfo)

        if uInfo is None or uid is None:
            await self.wsSendEncrypted(ws, {"type": "acceptInviteFailed"}, trackerId)
            return

        valid, targetServer = self.isInviteValid(decryptedBody["inviteID"])

        if targetServer is None or not valid:
            await self.wsSendEncrypted(ws, {"type": "acceptInviteFailed"}, trackerId)
            return

        if uid in targetServer["BanList"]:
            await self.wsSendEncrypted(ws, {"type": "acceptInviteFailed"}, trackerId)
            return

        targetServer["Users"].append(uid)
        uInfo["Servers"].append(targetServer["SID"])

        chat = self.getChatFromCID(targetServer["AnnouncementChat"])
        newMemberMsg = None

        if chat is not None and chat["CID"] != -1:
            newMemberMsg = {
                "SYSMSG": True,
                "MSGID": len(chat["messages"]),
                "TYPE": "newServerMember",
                "TARGET": uid,
                "time": int(time.time())
            }

            chat["messages"].append(newMemberMsg)

        await self.wsSendEncrypted(ws, {
            "type": "updateServers",
            "servers": uInfo["Servers"],
            "newServer": targetServer["SID"]
        }, trackerId)

        targetWS = []
        targetWS2 = []
        for ws2 in self.WS_CLIENTS:
            wsUID = getattr(ws2, "UID", None)
            targetInfo = self.getUserInfoFromUserId(wsUID)

            if wsUID is not None and targetInfo is not None and targetServer["SID"] in targetInfo["Servers"]:
                targetWS.append(ws2)

                if chat is not None and newMemberMsg is not None:
                    targetWS2.append(ws2)

        await self.wsBroadcastEncrypted(targetWS, {"type": "serverMembersUpdate", "SID": targetServer["SID"], "members": targetServer["Users"]})

        if chat is not None and newMemberMsg is not None:
            await self.wsBroadcastEncrypted(targetWS2, {"type": "newMsg", "CID": chat["CID"], "message": newMemberMsg})

    def removeUsrFromServer(self, sid: int, uid: int, byUid: int) -> bool:
        server = self.getServerFromSID(sid)

        if server is None:
            return False

        if byUid != server["Owner"]:
            return False

        targetUsrInfo = self.getUserInfoFromUserId(uid)
        if targetUsrInfo is None or byUid == targetUsrInfo["UID"] or sid not in targetUsrInfo["Servers"]:
            return False

        failed = False
        try:
            targetUsrInfo["Servers"].remove(sid)
            server["Users"].remove(uid)
        except:
            failed = True
            traceback.print_exc()
            logging.warning("Failed to remove user from server! Owner UID: %i, Target UID: %i, SID: %i", byUid, uid, sid)

        if failed:
            return False

        for inv in copy.copy(self.invites):
            if inv["SID"] == server["SID"] and inv["TO"] == targetUsrInfo["UID"]:
                self.invites.remove(inv)

        return True


    async def kickUsrFromServer(self, ws, decryptedBody, authToken, trackerId):
        if not self.checkFields(decryptedBody, ["SID", "UID"]):
            await self.wsSendEncrypted(ws, {"type": "kickUsrFailed"}, trackerId)
            return

        uid = self.getUserIdFromAuthToken(authToken)
        sid = decryptedBody["SID"]
        server = self.getServerFromSID(sid)

        if uid is None or server is None:
            await self.wsSendEncrypted(ws, {"type": "kickUsrFailed"}, trackerId)
            return

        if not self.removeUsrFromServer(sid, decryptedBody["UID"], uid):
            await self.wsSendEncrypted(ws, {"type": "kickUsrFailed"}, trackerId)
            return

        await self.wsSendEncrypted(ws, {"type": "kickUsrSuccess"}, trackerId)

        targetWS = []
        for ws2 in self.WS_CLIENTS:
            wsUID = getattr(ws2, "UID", None)
            targetInfo = self.getUserInfoFromUserId(wsUID)

            if wsUID is not None and targetInfo is not None:
                if sid in targetInfo["Servers"]:
                    targetWS.append(ws2)
                if wsUID == decryptedBody["UID"]:
                    await self.wsSendEncrypted(ws2, {"type": "serverGone", "servers": targetInfo["Servers"]})
        await self.wsBroadcastEncrypted(targetWS, {"type": "serverMembersUpdate", "SID": sid, "members": server["Users"]})

    async def banUsrFromServer(self, ws, decryptedBody, authToken, trackerId):
        if not self.checkFields(decryptedBody, ["SID", "UID"]):
            await self.wsSendEncrypted(ws, {"type": "banUsrFailed"}, trackerId)
            return

        uid = self.getUserIdFromAuthToken(authToken)
        sid = decryptedBody["SID"]
        server = self.getServerFromSID(sid)

        if uid is None or server is None:
            await self.wsSendEncrypted(ws, {"type": "banUsrFailed"}, trackerId)
            return

        if not self.removeUsrFromServer(sid, decryptedBody["UID"], uid):
            await self.wsSendEncrypted(ws, {"type": "banUsrFailed"}, trackerId)
            return

        server["BanList"].append(decryptedBody["UID"])

        await self.wsSendEncrypted(ws, {"type": "banUsrSuccess"}, trackerId)

        targetWS = []
        banMods = []
        for ws2 in self.WS_CLIENTS:
            wsUID = getattr(ws2, "UID", None)
            targetInfo = self.getUserInfoFromUserId(wsUID)

            if wsUID is not None and targetInfo is not None:
                if sid in targetInfo["Servers"]:
                    targetWS.append(ws2)
                if wsUID == uid: # TODO: Add mods that have ban perms
                    banMods.append(ws2)
                if wsUID == decryptedBody["UID"]:
                    await self.wsSendEncrypted(ws2, {"type": "serverGone", "servers": targetInfo["Servers"]})
        await self.wsBroadcastEncrypted(targetWS, {"type": "serverMembersUpdate", "SID": sid, "members": server["Users"]})
        await self.wsBroadcastEncrypted(banMods, {"type": "banlistUpdate", "SID": sid, "list": server["BanList"]})

    async def leaveServer(self, ws, decryptedBody, authToken, trackerId):
        if not self.checkFields(decryptedBody, ["SID"]):
            await self.wsSendEncrypted(ws, {"type": "leaveServerFailed"}, trackerId)
            return

        server = self.getServerFromSID(decryptedBody["SID"])

        if server is None:
            await self.wsSendEncrypted(ws, {"type": "leaveServerFailed"}, trackerId)
            return

        uInfo = self.getUserInfoFromToken(authToken)
        uid = self.getUserIdFromUserInfo(uInfo)

        if uid is None or uInfo is None:
            await self.wsSendEncrypted(ws, {"type": "leaveServerFailed"}, trackerId)
            return

        failed = False
        try:
            uInfo["Servers"].remove(server["SID"])
            server["Users"].remove(uid)
        except:
            failed = True
            traceback.print_exc()
            logging.warning("Failed to leave server! UID: %i, SID: %i", uid, server["SID"])

        if failed:
            await self.wsSendEncrypted(ws, {"type": "leaveServerFailed"}, trackerId)
            return

        for inv in copy.copy(self.invites):
            if inv["SID"] == server["SID"] and inv["TO"] == uid:
                self.invites.remove(inv)

        await self.wsSendEncrypted(ws, {"type": "serverGone", "servers": uInfo["Servers"]}, trackerId)

        if len(server["Users"]) == 0:
            self.delServer(server)
            return

        if uid == server["Owner"]:
            server["Owner"] = server["Users"][0]

        targetWS = []
        for ws2 in self.WS_CLIENTS:
            wsUID = getattr(ws2, "UID", None)
            targetInfo = self.getUserInfoFromUserId(wsUID)

            if wsUID is not None and targetInfo is not None:
                if server["SID"] in targetInfo["Servers"]:
                    targetWS.append(ws2)

        await self.wsBroadcastEncrypted(targetWS, {"type": "serverMembersUpdate", "SID": server["SID"], "members": server["Users"]})

    async def checkInviteValid(self, ws, decryptedBody, authToken, trackerId):
        if not self.checkFields(decryptedBody, ["inviteID"]):
            await self.wsSendEncrypted(ws, {"type": "checkInviteFailed", "isValid": False}, trackerId)
            return

        uInfo = self.getUserInfoFromToken(authToken)
        uid = self.getUserIdFromUserInfo(uInfo)

        if uInfo is None or uid is None:
            await self.wsSendEncrypted(ws, {"type": "checkInviteFailed", "isValid": False}, trackerId)
            return

        valid, targetServer = self.isInviteValid(decryptedBody["inviteID"])
        if targetServer is None or not valid:
            await self.wsSendEncrypted(ws, {"type": "checkInviteSuccess", "isValid": False}, trackerId)
            return

        if uid in targetServer["BanList"]:
            await self.wsSendEncrypted(ws, {"type": "checkInviteSuccess", "isValid": False, "banned": True}, trackerId)
            return

        await self.wsSendEncrypted(ws, {"type": "checkInviteSuccess", "isValid": True}, trackerId)

    async def transferOwnershipGc(self, ws, decryptedBody, authToken, trackerId):
        if not self.checkFields(decryptedBody, ["CID", "UID"]):
            await self.wsSendEncrypted(ws, {"type": "transferOwnershipGcFailed"}, trackerId)
            return

        chat = self.getChatFromCID(decryptedBody["CID"])
        selfInfo = self.getUserInfoFromToken(authToken)
        selfUid = self.getUserIdFromUserInfo(selfInfo)

        if chat is None or selfUid != chat["Owner"] or chat["Owner"] == decryptedBody["UID"] or decryptedBody["UID"] not in chat["Recipients"]:
            await self.wsSendEncrypted(ws, {"type": "transferOwnershipGcFailed"}, trackerId)
            return

        chat["Owner"] = decryptedBody["UID"]
        chat["messages"].append({
            "SYSMSG": True,
            "MSGID": len(chat["messages"]),
            "TYPE": "transferOwnership",
            "TARGET": decryptedBody["UID"],
            "time": int(time.time())
        })

        await self.wsSendEncrypted(ws, {"type": "transferOwnershipGcSuccess"}, trackerId)

        targetWS = []
        for ws2 in self.WS_CLIENTS:
            wsUID = getattr(ws2, "UID", None)
            targetInfo = self.getUserInfoFromUserId(wsUID)

            if wsUID is not None and targetInfo is not None and chat["CID"] in targetInfo["Chats"]:
                targetWS.append(ws2)

        await self.wsBroadcastEncrypted(targetWS, {"type": "metaChatUpdate", "chat": chat})

    async def transferOwnershipServer(self, ws, decryptedBody, authToken, trackerId):
        if not self.checkFields(decryptedBody, ["SID", "UID"]):
            await self.wsSendEncrypted(ws, {"type": "transferOwnershipServerFailed"}, trackerId)
            return

        server = self.getServerFromSID(decryptedBody["SID"])
        selfInfo = self.getUserInfoFromToken(authToken)
        selfUid = self.getUserIdFromUserInfo(selfInfo)

        if server is None or selfUid != server["Owner"] or server["Owner"] == decryptedBody["UID"] or decryptedBody["UID"] not in server["Users"]:
            await self.wsSendEncrypted(ws, {"type": "transferOwnershipServerFailed"}, trackerId)
            return

        server["Owner"] = decryptedBody["UID"]

        chat = self.getChatFromCID(server["AnnouncementChat"])
        newMemberMsg = None

        if chat is not None and chat["CID"] != -1:
            newMemberMsg = {
                "SYSMSG": True,
                "MSGID": len(chat["messages"]),
                "TYPE": "transferOwnership",
                "TARGET": decryptedBody["UID"],
                "time": int(time.time())
            }

            chat["messages"].append(newMemberMsg)

        await self.wsSendEncrypted(ws, {"type": "transferOwnershipServerSuccess"}, trackerId)

        targetWS = []
        targetWS2 = []
        for ws2 in self.WS_CLIENTS:
            wsUID = getattr(ws2, "UID", None)
            targetInfo = self.getUserInfoFromUserId(wsUID)

            if wsUID is not None and targetInfo is not None and server["SID"] in targetInfo["Servers"]:
                targetWS.append(ws2)

                if chat is not None and newMemberMsg is not None:
                    targetWS2.append(ws2)

        await self.wsBroadcastEncrypted(targetWS, {"type": "serverOwnerUpdate", "SID": server["SID"], "owner": server["Owner"]})

        if chat is not None and newMemberMsg is not None:
            await self.wsBroadcastEncrypted(targetWS2, {"type": "newMsg", "CID": chat["CID"], "message": newMemberMsg})

    async def moveChannel(self, ws, decryptedBody, authToken, trackerId):
        if not self.checkFields(decryptedBody, ["SID", "currCate", "currIdx", "targetCate", "targetIdx"]):
            await self.wsSendEncrypted(ws, {"type": "moveChannelFailed"}, trackerId)
            return

        server = self.getServerFromSID(decryptedBody["SID"])
        selfInfo = self.getUserInfoFromToken(authToken)
        selfUid = self.getUserIdFromUserInfo(selfInfo)

        if server is None or selfUid != server["Owner"]:
            await self.wsSendEncrypted(ws, {"type": "moveChannelFailed"}, trackerId)
            return

        if len(server["Categories"]) <= decryptedBody["targetCate"] or len(server["Categories"]) <= decryptedBody["currCate"]:
            await self.wsSendEncrypted(ws, {"type": "moveChannelFailed"}, trackerId)
            return

        currCate: dict | None = None
        targetCate: dict | None = None
        for cate in server["Categories"]:
            if cate["categoryID"] == decryptedBody["currCate"]:
                currCate = cate
            if cate["categoryID"] == decryptedBody["targetCate"]:
                targetCate = cate

        if currCate is None or targetCate is None:
            await self.wsSendEncrypted(ws, {"type": "moveChannelFailed"}, trackerId)
            return

        currIdx = decryptedBody["currIdx"]
        targetIdx = decryptedBody["targetIdx"]
        cid = -1

        try:
            cid = currCate["Chats"].pop(currIdx)
        except IndexError:
            await self.wsSendEncrypted(ws, {"type": "moveChannelFailed"}, trackerId)
            return

        if cid == -1:
            await self.wsSendEncrypted(ws, {"type": "moveChannelFailed"}, trackerId)
            return

        if currCate["categoryID"] == targetCate["categoryID"] and currIdx < targetIdx:
            targetIdx -= 1

        targetCate["Chats"].insert(targetIdx, cid)

        await self.wsSendEncrypted(ws, {"type": "moveChannelSuccess"}, trackerId)

        targetWS = []
        for ws2 in self.WS_CLIENTS:
            wsUID = getattr(ws2, "UID", None)
            targetInfo = self.getUserInfoFromUserId(wsUID)

            if wsUID is not None and targetInfo is not None and decryptedBody["SID"] in targetInfo["Servers"]:
                targetWS.append(ws2)

        await self.wsBroadcastEncrypted(targetWS, {"type": "serverContentUpdate", "SID": server["SID"], "categories": server["Categories"]})

    async def moveCategory(self, ws, decryptedBody, authToken, trackerId):
        if not self.checkFields(decryptedBody, ["SID", "currCate", "targetCate"]):
            await self.wsSendEncrypted(ws, {"type": "moveCategoryFailed"}, trackerId)
            return

        server = self.getServerFromSID(decryptedBody["SID"])
        selfInfo = self.getUserInfoFromToken(authToken)
        selfUid = self.getUserIdFromUserInfo(selfInfo)

        if server is None or selfUid != server["Owner"]:
            await self.wsSendEncrypted(ws, {"type": "moveCategoryFailed"}, trackerId)
            return

        currCate: dict | None = None
        try:
            currCate = server["Categories"].pop(decryptedBody["currCate"])
        except IndexError:
            await self.wsSendEncrypted(ws, {"type": "moveCategoryFailed"}, trackerId)
            return

        if currCate is None:
            await self.wsSendEncrypted(ws, {"type": "moveCategoryFailed"}, trackerId)
            return

        targetCate = decryptedBody["targetCate"]

        if decryptedBody["currCate"] < targetCate:
            targetCate -= 1

        server["Categories"].insert(targetCate, currCate)

        await self.wsSendEncrypted(ws, {"type": "moveCategorySuccess"}, trackerId)

        targetWS = []
        for ws2 in self.WS_CLIENTS:
            wsUID = getattr(ws2, "UID", None)
            targetInfo = self.getUserInfoFromUserId(wsUID)

            if wsUID is not None and targetInfo is not None and decryptedBody["SID"] in targetInfo["Servers"]:
                targetWS.append(ws2)

        await self.wsBroadcastEncrypted(targetWS, {"type": "serverContentUpdate", "SID": server["SID"], "categories": server["Categories"]})

    async def editChannelInfo(self, ws, decryptedBody, authToken, trackerId):
        if not self.checkFields(decryptedBody, ["CID", "name"]):
            await self.wsSendEncrypted(ws, {"type": "editChannelInfoFailed"}, trackerId)
            return

        chat = self.getChatFromCID(decryptedBody["CID"])

        if chat is None:
            await self.wsSendEncrypted(ws, {"type": "editChannelInfoFailed"}, trackerId)
            return

        server = self.getServerFromSID(chat["Server"])
        selfUid = self.getUserIdFromAuthToken(authToken)

        if server is None or selfUid != server["Owner"]:
            await self.wsSendEncrypted(ws, {"type": "editChannelInfoFailed"}, trackerId)
            return

        newName = decryptedBody["name"].strip()
        if len(newName) == 0 or len(newName) > 100:
            await self.wsSendEncrypted(ws, {"type": "editChannelInfoFailed"}, trackerId)
            return

        chat["Name"] = newName

        await self.wsSendEncrypted(ws, {"type": "editChannelInfoSuccess"}, trackerId)

        targetWS = []
        for ws2 in self.WS_CLIENTS:
            wsUID = getattr(ws2, "UID", None)
            targetInfo = self.getUserInfoFromUserId(wsUID)

            if wsUID is not None and targetInfo is not None and server["SID"] in targetInfo["Servers"]:
                targetWS.append(ws2)

        await self.wsBroadcastEncrypted(targetWS, {"type": "chatNameUpdate", "CID": chat["CID"], "name": chat["Name"]})

    async def deleteChannel(self, ws, decryptedBody, authToken, trackerId):
        if not self.checkFields(decryptedBody, ["CID"]):
            await self.wsSendEncrypted(ws, {"type": "deleteChannelFailed"}, trackerId)
            return

        chat = self.getChatFromCID(decryptedBody["CID"])

        if chat is None:
            await self.wsSendEncrypted(ws, {"type": "deleteChannelFailed"}, trackerId)
            return

        server = self.getServerFromSID(chat["Server"])
        selfUid = self.getUserIdFromAuthToken(authToken)

        if server is None or selfUid != server["Owner"]:
            await self.wsSendEncrypted(ws, {"type": "deleteChannelFailed"}, trackerId)
            return

        self.delChat(chat)

        if decryptedBody["CID"] == server["AnnouncementChat"]:
            server["AnnouncementChat"] = -1

        done = False
        for cate in server["Categories"]:
            for cht in cate["Chats"]:
                if cht == decryptedBody["CID"]:
                    cate["Chats"].remove(cht)
                    done = True
                    break
            if done:
                break

        await self.wsSendEncrypted(ws, {"type": "deleteChannelSuccess"}, trackerId)

        targetWS = []
        for ws2 in self.WS_CLIENTS:
            wsUID = getattr(ws2, "UID", None)
            targetInfo = self.getUserInfoFromUserId(wsUID)

            if wsUID is not None and targetInfo is not None and server["SID"] in targetInfo["Servers"]:
                targetWS.append(ws2)

        await self.wsBroadcastEncrypted(targetWS, {"type": "serverContentUpdate", "SID": server["SID"], "categories": server["Categories"], "newAnnouncementChat": server["AnnouncementChat"]})

    async def editCategoryInfo(self, ws, decryptedBody, authToken, trackerId):
        if not self.checkFields(decryptedBody, ["SID", "categoryID", "name"]):
            await self.wsSendEncrypted(ws, {"type": "editCategoryInfoFailed"}, trackerId)
            return

        server = self.getServerFromSID(decryptedBody["SID"])
        selfUid = self.getUserIdFromAuthToken(authToken)

        if server is None or selfUid != server["Owner"]:
            await self.wsSendEncrypted(ws, {"type": "editCategoryInfoFailed"}, trackerId)
            return

        newName = decryptedBody["name"].strip()
        if len(newName) == 0 or len(newName) > 100:
            await self.wsSendEncrypted(ws, {"type": "editCategoryInfoFailed"}, trackerId)
            return

        for cate in server["Categories"]:
            if cate["categoryID"] == decryptedBody["categoryID"]:
                cate["name"] = newName
                break

        await self.wsSendEncrypted(ws, {"type": "editCategoryInfoSuccess"}, trackerId)

        targetWS = []
        for ws2 in self.WS_CLIENTS:
            wsUID = getattr(ws2, "UID", None)
            targetInfo = self.getUserInfoFromUserId(wsUID)

            if wsUID is not None and targetInfo is not None and server["SID"] in targetInfo["Servers"]:
                targetWS.append(ws2)

        await self.wsBroadcastEncrypted(targetWS, {"type": "serverContentUpdate", "SID": server["SID"], "categories": server["Categories"]})

    async def deleteCategory(self, ws, decryptedBody, authToken, trackerId):
        if not self.checkFields(decryptedBody, ["SID", "categoryID"]):
            await self.wsSendEncrypted(ws, {"type": "deleteCategoryFailed"}, trackerId)
            return

        server = self.getServerFromSID(decryptedBody["SID"])
        selfUid = self.getUserIdFromAuthToken(authToken)

        if server is None or selfUid != server["Owner"]:
            await self.wsSendEncrypted(ws, {"type": "deleteCategoryFailed"}, trackerId)
            return

        for cate in server["Categories"]:
            if cate["categoryID"] == decryptedBody["categoryID"]:
                for cht in cate["Chats"]:
                    if cht == server["AnnouncementChat"]:
                        server["AnnouncementChat"] = -1
                    chat = self.getChatFromCID(cht)

                    if chat is not None:
                        self.delChat(chat)

                cate["name"] = "[deleted]"
                cate["Chats"] = []
                cate["deleted"] = True
                break

        await self.wsSendEncrypted(ws, {"type": "deleteCategorySuccess"}, trackerId)

        targetWS = []
        for ws2 in self.WS_CLIENTS:
            wsUID = getattr(ws2, "UID", None)
            targetInfo = self.getUserInfoFromUserId(wsUID)

            if wsUID is not None and targetInfo is not None and server["SID"] in targetInfo["Servers"]:
                targetWS.append(ws2)

        await self.wsBroadcastEncrypted(targetWS, {"type": "serverContentUpdate", "SID": server["SID"], "categories": server["Categories"], "newAnnouncementChat": server["AnnouncementChat"]})

    async def moveServerIcon(self, ws, decryptedBody, authToken, trackerId):
        if not self.checkFields(decryptedBody, ["currInd", "targetInd"]):
            await self.wsSendEncrypted(ws, {"type": "moveServerIconFailed"}, trackerId)
            return

        selfInfo = self.getUserInfoFromToken(authToken)

        if selfInfo is None:
            await self.wsSendEncrypted(ws, {"type": "moveServerIconFailed"}, trackerId)
            return

        currIcon: dict | None = None
        try:
            currIcon = selfInfo["Servers"].pop(decryptedBody["currInd"])
        except IndexError:
            await self.wsSendEncrypted(ws, {"type": "moveServerIconFailed"}, trackerId)
            return

        if currIcon is None:
            await self.wsSendEncrypted(ws, {"type": "moveServerIconFailed"}, trackerId)
            return

        targetInd = decryptedBody["targetInd"]

        if decryptedBody["currInd"] < targetInd:
            targetInd -= 1

        selfInfo["Servers"].insert(targetInd, currIcon)

        await self.wsSendEncrypted(ws, {"type": "updateServers", "servers": selfInfo["Servers"]}, trackerId)

    async def editServerInfo(self, ws, decryptedBody, authToken, trackerId):
        if not self.checkFields(decryptedBody, ["SID", "name", "icon", "ac"]):
            await self.wsSendEncrypted(ws, {"type": "editServerInfoFailed"}, trackerId)
            return

        server = self.getServerFromSID(decryptedBody["SID"])
        selfUid = self.getUserIdFromAuthToken(authToken)

        if server is None or selfUid != server["Owner"]:
            await self.wsSendEncrypted(ws, {"type": "editServerInfoFailed"}, trackerId)
            return

        newName = decryptedBody["name"].strip()
        if len(newName) == 0 or len(newName) > 100:
            await self.wsSendEncrypted(ws, {"type": "editServerInfoFailed"}, trackerId)
            return

        if len(decryptedBody["icon"]) > config.MAX_ICON_SIZE:
            await self.wsSendEncrypted(ws, {"type":"editServerInfoFailed"}, trackerId)
            return

        newIcon = self.resizePfp(decryptedBody["icon"])

        if len(newIcon) > config.MAX_ICON_SIZE:
            await self.wsSendEncrypted(ws, {"type":"editServerInfoFailed"}, trackerId)
            return

        newAC = decryptedBody["ac"]

        if newAC != -1:
            newACChat = self.getChatFromCID(newAC)

            if newACChat is None or newACChat["Server"] != server["SID"]:
                await self.wsSendEncrypted(ws, {"type": "editServerInfoFailed"}, trackerId)
                return

        server["Icon"] = newIcon
        server["Name"] = newName
        server["AnnouncementChat"] = newAC

        await self.wsSendEncrypted(ws, {"type": "editServerInfoSuccess"}, trackerId)

        targetWS = []
        for ws2 in self.WS_CLIENTS:
            wsUID = getattr(ws2, "UID", None)
            targetInfo = self.getUserInfoFromUserId(wsUID)

            if wsUID is not None and targetInfo is not None and server["SID"] in targetInfo["Servers"]:
                targetWS.append(ws2)

        await self.wsBroadcastEncrypted(targetWS, {"type": "serverUpdate", "SID": server["SID"], "name": newName, "icon": newIcon, "ac": newAC})

    async def reqResetPwdToken(self, ws, decryptedBody, authToken, trackerId):
        if not self.checkFields(decryptedBody, ["pwd"]):
            await self.wsSendEncrypted(ws, {"type": "reqResetPwdTokenFailed"}, trackerId)
            return

        usrInfo = self.getUserInfoFromToken(authToken)
        usrId = self.getUserIdFromUserInfo(usrInfo)
        usrPwd = base64.b64decode(decryptedBody["pwd"])

        if usrInfo is None or usrId is None:
            try:
                self.PWD_HASHER.verify(self.DUMMY_HASH, usrPwd)
            except:
                pass

            await self.wsSendEncrypted(ws, {"type": "reqResetPwdTokenFailed"}, trackerId)
            return

        pwdCorrect, _ = self.verifyPwd(usrPwd.decode("utf-8"), usrInfo["PWD"])

        if not pwdCorrect:
            await self.wsSendEncrypted(ws, {"type": "reqResetPwdTokenFailed"}, trackerId)
            return

        token = secrets.token_urlsafe(256)
        foundOld = False

        for tk in self.RESET_PWD_TOKENS:
            if tk["UID"] == usrId:
                tk["TK"] = token
                tk["EXPIRE"] = time.time() + config.RESET_PWD_TOKEN_EXPIRE_SEC
                foundOld = True
                break

        if not foundOld:
            self.RESET_PWD_TOKENS.append({
                "UID": usrId,
                "TK": token,
                "EXPIRE": time.time() + config.RESET_PWD_TOKEN_EXPIRE_SEC
            })

        await self.wsSendEncrypted(ws, {"type": "reqResetPwdTokenSuccess", "tk": token}, trackerId)
        return

    async def resetPwd(self, ws, decryptedBody, authToken, trackerId):
        if not self.checkFields(decryptedBody, ["pwd", "tk"]):
            await self.wsSendEncrypted(ws, {"type": "resetPwdFailed"}, trackerId)
            return

        usrInfo = self.getUserInfoFromToken(authToken)
        usrId = self.getUserIdFromUserInfo(usrInfo)
        usrPwd = base64.b64decode(decryptedBody["pwd"])
        token = decryptedBody["tk"]
        allow = False

        if usrInfo is None or usrId is None:
            try:
                self.PWD_HASHER.verify(self.DUMMY_HASH, usrPwd)
            except: pass

            await self.wsSendEncrypted(ws, {"type": "reqResetPwdTokenFailed"}, trackerId)
            return

        for tk in self.RESET_PWD_TOKENS:
            if tk["UID"] == usrId and tk["TK"] == token and tk["EXPIRE"] - time.time() > 0:
                self.RESET_PWD_TOKENS.remove(tk)
                allow = True
                break

        if not allow:
            await self.wsSendEncrypted(ws, {"type": "resetPwdFailed"}, trackerId)
            return

        pwdHashed = self.PWD_HASHER.hash(usrPwd)
        usrInfo["PWD"] = pwdHashed

        await self.wsSendEncrypted(ws, {"type": "resetPwdSuccess"}, trackerId)

    async def idleStatusChange(self, ws, decryptedBody, authToken, trackerId):
        if not self.checkFields(decryptedBody, ["idle"]):
            await self.wsSendEncrypted(ws, {"type": "idleStatusChangeFailed"}, trackerId)
            return

        uid = self.getUserIdFromAuthToken(authToken)

        if uid is None:
            await self.wsSendEncrypted(ws, {"type": "idleStatusChangeFailed"}, trackerId)
            return

        await self.setUsrStatus(uid, 2 if decryptedBody["idle"] else 1)
        await self.wsSendEncrypted(ws, {"type": "idleStatusChangeSuccess"}, trackerId)

    async def statusOverride(self, ws, decryptedBody, authToken, trackerId):
        if not self.checkFields(decryptedBody, ["status"]):
            await self.wsSendEncrypted(ws, {"type": "statusOverrideFailed"}, trackerId)
            return

        uid = self.getUserIdFromAuthToken(authToken)

        if uid is None:
            await self.wsSendEncrypted(ws, {"type": "statusOverrideFailed"}, trackerId)
            return

        uinfo = self.getUserInfoFromUserId(uid)

        if uinfo is None:
            await self.wsSendEncrypted(ws, {"type": "statusOverrideFailed"}, trackerId)
            return

        uinfo["statusOverride"] = decryptedBody["status"]

        await self.setUsrStatus(uid, decryptedBody["status"])
        await self.wsSendEncrypted(ws, {"type": "statusOverrideSuccess"}, trackerId)

    async def reqAudioInfo(self, ws, decryptedBody, authToken, trackerId):
        if not self.checkFields(decryptedBody, ["embed"]):
            await self.wsSendEncrypted(ws, {"type": "reqAudioInfoFailed"}, trackerId)
            return

        filePath: pathlib.Path = config.WEB_DIR / decryptedBody["embed"]

        if not filePath.exists():
            await self.wsSendEncrypted(ws, {"type": "reqAudioInfoFailed"}, trackerId)
            return

        if config.CDN_DIR.resolve() not in filePath.resolve().parents:
            await self.wsSendEncrypted(ws, {"type": "reqAudioInfoFailed"}, trackerId)
            return

        fileCont: bytes | None = None
        with open(filePath, "rb") as f:
            fileCont = f.read()
            f.close()

        if fileCont is None:
            await self.wsSendEncrypted(ws, {"type": "reqAudioInfoFailed"}, trackerId)
            return

        try:
            decrypted = self.fernet.decrypt(fileCont)
            artist = None
            cover = None

            try:
                decryptedIO = io.BytesIO(decrypted)
                tags = ID3(decryptedIO)

                artist = tags.get("TPE1", None)
                cover = None

                for tag in tags.values():
                    if tag.FrameID == "APIC":
                        cover = self.resizePfpBytes(tag.data)
                        break

                if artist is not None:
                    artist = artist.text[0]
            except:
                pass

            await self.wsSendEncrypted(ws, {"type": "reqAudioInfoSuccess", "size": len(decrypted), "artist": artist, "cover": cover}, trackerId)
        except:
            await self.wsSendEncrypted(ws, {"type": "reqAudioInfoFailed"}, trackerId)

    async def vcUpdate(self, cid):
        chat = self.getChatFromCID(cid)

        if chat is None:
            return

        startTime = -1
        if cid in self.vcMeta:
            startTime = self.vcMeta[cid]["sTime"]

        serverVcMembers = []

        if "Server" in chat:
            server = self.getServerFromSID(chat["Server"])

            if server:
                serverChats = self.getChatsInServer(server)

                for chatId in serverChats:
                    if chatId in self.activeVCs:
                        for ws2 in self.activeVCs[chatId]:
                            serverVcMembers.append(getattr(ws2, "UID", -1))

        members = []

        for ws2 in self.activeVCs[cid]:
            authToken2: str | None = getattr(ws2, "authToken", None)
            usrId = self.getUserIdFromAuthToken(authToken2)

            if usrId is not None:
                members.append(usrId)

        clients = []

        for ws2 in self.WS_CLIENTS:
            if self.tokenInChat(getattr(ws2, "authToken", None), cid):
                clients.append(ws2)

        await self.wsBroadcastEncrypted(clients, {"type": "vcUpdate", "CID": cid, "SID": chat["Server"] if "Server" in chat else -1, "vcMembers": members, "sVcMembers": serverVcMembers, "vcStartTime": startTime})

    async def joinVC(self, ws, decryptedBody, authToken, trackerId) -> None:
        if not self.checkFields(decryptedBody, ["CID"]):
            await self.wsSendEncrypted(ws, {"type": "joinVCFailed"}, trackerId)
            return

        if not config.VC_ENABLED:
            await self.wsSendEncrypted(ws, {"type": "joinVCFailed"}, trackerId)
            return

        cid = decryptedBody["CID"]

        if not self.tokenInChat(authToken, cid):
            await self.wsSendEncrypted(ws, {"type": "joinVCFailed"}, trackerId)
            return

        if cid in self.activeVCs:
            self.activeVCs[cid].append(ws)
        else:
            self.activeVCs[cid] = [ws]
            self.vcMeta[cid] = {
                "sTime": time.time()
            }

        setattr(ws, "currVC", cid)
        await self.wsSendEncrypted(ws, {"type": "joinVCSuccess"}, trackerId)
        await self.vcUpdate(cid)

    async def leaveVC(self, ws, decryptedBody, authToken, trackerId) -> None:
        currVC = getattr(ws, "currVC", None)

        if currVC is None:
            await self.wsSendEncrypted(ws, {"type": "leaveVCFailed"}, trackerId)
            return

        setattr(ws, "currVC", None)
        setattr(ws, "vcState", {})

        try:
            self.activeVCs[currVC].remove(ws)
        except:
            await self.wsSendEncrypted(ws, {"type": "leaveVCFailed"}, trackerId)
            return

        await self.wsSendEncrypted(ws, {"type": "leaveVCSuccess"}, trackerId)
        await self.vcUpdate(currVC)

        if len(self.activeVCs[currVC]) == 0:
            del self.activeVCs[currVC]

    async def reqVcState(self, ws, decryptedBody, authToken, trackerId) -> None:
        if not self.checkFields(decryptedBody, ["CID"]):
            await self.wsSendEncrypted(ws, {"type": "reqVcStateFailed"}, trackerId)
            return

        if not self.tokenInChat(authToken, decryptedBody["CID"]):
            await self.wsSendEncrypted(ws, {"type": "reqVcStateFailed"}, trackerId)
            return

        vcState = {}
        clients = self.activeVCs[decryptedBody["CID"]]
        for client in clients:
            uid = getattr(client, "UID", None)
            state = getattr(client, "vcState", None)

            if uid is None or state is None:
                continue

            vcState[str(uid)] = state

        await self.wsSendEncrypted(ws, {"type": "reqVcStateSuccess", "state": vcState}, trackerId)

    async def setPref(self, ws, decryptedBody, authToken, trackerId) -> None:
        if not self.checkFields(decryptedBody, ["key", "value"]):
            await self.wsSendEncrypted(ws, {"type": "setPrefFailed"}, trackerId)
            return

        usrInfo = self.getUserInfoFromToken(authToken)

        if usrInfo is None:
            await self.wsSendEncrypted(ws, {"type": "setPrefFailed"}, trackerId)
            return

        if "Pref" not in usrInfo:
            usrInfo["Pref"] = {}

        usrInfo["Pref"][decryptedBody["key"]] = decryptedBody["value"]

        await self.wsSendEncrypted(ws, {"type": "setPrefSuccess"}, trackerId)

    async def wsHandler(self, ws: ServerConnection):
        self.WS_CLIENTS.add(ws)

        try:
            authToken: str | None = getattr(ws, "authToken", None)

            if authToken:
                usrID = self.getUserIdFromAuthToken(authToken)

                if usrID is not None:
                    setattr(ws, "UID", usrID)
                    await self.setUsrStatus(usrID, 1)

            async for message in ws:
                msgDecoded = orjson.loads(message)

                if "type" in msgDecoded and msgDecoded["type"] == "encrypt-key-xch":
                    await self.handleEncryption(ws, msgDecoded)
                    continue

                if "encryption" in msgDecoded and msgDecoded["encryption"] == "AES":
                    decryptedBody, trackerId = self.decrypt(ws, msgDecoded)

                    if decryptedBody is None:
                        await self.wsSendEncrypted(ws, {"type": "unknownRequest"}, trackerId)
                        continue

                    if self.checkFields(decryptedBody, ["action"]):
                        currVC = getattr(ws, "currVC", None)
                        uid = getattr(ws, "UID", None)

                        if currVC is not None and uid is not None and currVC in self.activeVCs:
                            decryptedBody["uid"] = uid
                            decryptedBody["sTimestamp"] = round(time.time() * 1000)

                            if decryptedBody["action"] == "stateUpdate":
                                setattr(ws, "vcState", decryptedBody)

                            elif decryptedBody["action"] == "ping":
                                await self.wsSendEncrypted(ws, decryptedBody)
                                continue

                            clients = self.activeVCs[currVC].copy()
                            clients.remove(ws)
                            await self.wsBroadcastEncrypted(clients, decryptedBody)

                        continue

                    if not self.checkFields(decryptedBody, ["type"]):
                        await self.wsSendEncrypted(ws, {"type": "unknownRequest"}, trackerId)
                        continue

                    if decryptedBody["type"] == "login":
                        if not self.checkFields(decryptedBody, ["username", "password"]):
                            await self.wsSendEncrypted(ws, {"type": "loginFailed"})
                            continue

                        if not self.validateUsername(decryptedBody["username"]):
                            await self.wsSendEncrypted(ws, {"type": "loginFailed"})
                            continue

                        wsIp = ws.remote_address[0]

                        if wsIp in self.LOGIN_RATELIMITED_IPS:
                            if time.time() - self.LOGIN_RATELIMITED_IPS[wsIp]["lastFailed"] < config.LOGIN_RATELIMIT_CLEAR_AFTER:
                                numAttempts = self.LOGIN_RATELIMITED_IPS[wsIp]["numFailed"]
                                numMults = numAttempts - config.MAX_FAILED_LOGINS_UNTIL_RATELIMIT

                                if numMults >= 0:
                                    totalTime = min(config.LOGIN_RATELIMIT_INITIAL * math.pow(config.LOGIN_RATELIMIT_MULTI, numMults), config.LOGIN_RATELIMIT_MAX)
                                    remainingTime = -(time.time() - (self.LOGIN_RATELIMITED_IPS[wsIp]["lastFailed"] + totalTime))

                                    if remainingTime > 0:
                                        await self.wsSendEncrypted(ws, {"type": "loginFailed", "retryAfter": remainingTime})
                                        continue
                            else:
                                self.LOGIN_RATELIMITED_IPS[wsIp]["numFailed"] = 0

                        found = False

                        usrPwd = base64.b64decode(decryptedBody["password"])

                        for usr in self.users:
                            if usr["USRNAME"] == decryptedBody["username"] and usr["PWD"] != "":
                                found = True
                                verified, newHash = self.verifyPwd(usrPwd.decode("utf-8"), usr["PWD"])

                                if newHash is not None:
                                    usr["PWD"] = newHash

                                if verified:
                                    token = secrets.token_urlsafe(32)
                                    self.SHORT_REDIRECT_TOKENS[usr["USRNAME"]] = {"TOKEN":token,"EXPIRES": time.time() + config.REDIRECT_TOKEN_EXPIRES_SEC}
                                    await self.wsSendEncrypted(ws, {"type":"loginSuccess","redirect":f"/api/login?TK={token}"})

                                    if config.LOGIN_RATELIMIT_CLEAR_AFTER_SUCCESS and wsIp in self.LOGIN_RATELIMITED_IPS:
                                        self.LOGIN_RATELIMITED_IPS[wsIp]["numFailed"] = 0
                                else:
                                    await self.wsSendEncrypted(ws, {"type":"loginFailed"})

                                break

                        if not found:
                            try:
                                if ws.remote_address[0] in self.LOGIN_RATELIMITED_IPS:
                                    self.LOGIN_RATELIMITED_IPS[wsIp]["numFailed"] += 1
                                    self.LOGIN_RATELIMITED_IPS[wsIp]["lastFailed"] = time.time()
                                else:
                                    self.LOGIN_RATELIMITED_IPS[wsIp] = {"numFailed": 1, "lastFailed": time.time()}

                                self.PWD_HASHER.verify(self.DUMMY_HASH, usrPwd)
                            except: pass

                            await self.wsSendEncrypted(ws, {"type":"loginFailed"})

                            numAttempts = self.LOGIN_RATELIMITED_IPS[wsIp]["numFailed"]
                            numMults = numAttempts - config.MAX_FAILED_LOGINS_UNTIL_RATELIMIT

                            if numMults >= 0:
                                totalTime = min(config.LOGIN_RATELIMIT_INITIAL * math.pow(config.LOGIN_RATELIMIT_MULTI, numMults), config.LOGIN_RATELIMIT_MAX)
                                remainingTime = -(time.time() - (self.LOGIN_RATELIMITED_IPS[wsIp]["lastFailed"] + totalTime))

                                if remainingTime > 0:
                                    await self.wsSendEncrypted(ws, {"type": "loginFailed", "retryAfter": remainingTime})
                        continue

                    if decryptedBody["type"] == "signup":
                        if not self.checkFields(decryptedBody, ["realname", "username", "password", "securityKey"]):
                            await self.wsSendEncrypted(ws, {"type": "signupFailed", "reason": "Request error. Please contact the server owner for help."})
                            continue

                        allowed = True

                        for ip in copy.copy(self.SIGNUP_RATELIMITED_IPS):
                            if ip["ip"] == ws.remote_address[0]:
                                if ip["expire"] > time.time():
                                    allowed = False
                                else:
                                    self.SIGNUP_RATELIMITED_IPS.remove(ip)

                        if not allowed:
                            await self.wsSendEncrypted(ws, {"type": "signupFailed", "reason": f"You have been ratelimited. Please try again in {int(config.ACC_CREATION_COOLDOWN_SEC / 60)} minutes."})
                            continue

                        name = decryptedBody["realname"].strip()
                        username = decryptedBody["username"].strip()
                        password = base64.b64decode(decryptedBody["password"])
                        securityKey = decryptedBody["securityKey"]

                        if not self.validateUsername(username):
                            await self.wsSendEncrypted(ws, {"type": "signupFailed", "reason": "Username must only contain uppercase, lowercase, numbers, and underscores. It must also be at least 3 characters."})
                            continue

                        allowed = True
                        for usr in self.users:
                            if usr["USRNAME"] == username:
                                allowed = False

                        if not allowed:
                            await self.wsSendEncrypted(ws, {"type": "signupFailed", "reason": "That username is already in use!"})
                            continue

                        with open(config.SECURITY_DIR / f"{username}.sq", "wb") as f:
                            f.write(self.fernet.encrypt(orjson.dumps({"name": name, "username": username, "secQ": securityKey})))
                            f.close()

                        uid = len(self.users)
                        self.users.append({"UID": uid, "USRNAME": username, "PWD": self.PWD_HASHER.hash(password), "Displayname": username, "Birthday": None, "BirthdayV": "PRIVATE", "AccCreated": time.time(), "Pronouns": "", "Bio": "", "PFP": self.DEFAULT_PFPS[secrets.randbelow(len(self.DEFAULT_PFPS))], "Friends": [], "Chats": [0], "FriendRequests": [], "ReadMsgs": {"0": 0}, "Servers": [], "Pref": {}})

                        chat0 = self.getChatFromCID(0)

                        if config.AUTOJOIN_CHAT_0 and chat0 is not None:
                            chat0["Recipients"].append(uid)
                            chat0["messages"].append({
                                "SYSMSG": True,
                                "MSGID": len(chat0["messages"]),
                                "TYPE": "newServerMember",
                                "TARGET": uid,
                                "time": int(time.time())
                            })

                            targetWS = []
                            for ws2 in self.WS_CLIENTS:
                                wsUID = getattr(ws2, "UID", None)
                                if wsUID is not None and wsUID in chat0["Recipients"]:
                                    targetWS.append(ws2)

                            await self.wsBroadcastEncrypted(targetWS, {"type": "metaChatUpdate", "chat": chat0})

                        self.SIGNUP_RATELIMITED_IPS.append({"ip": ws.remote_address[0], "expire": time.time() + config.ACC_CREATION_COOLDOWN_SEC})

                        await self.wsSendEncrypted(ws, {"type": "signupSuccess", "redirect": "/signupSuccess.html"})
                        continue

                    if decryptedBody["type"] == "logout":
                        usrName = self.getUsernameFromAuthToken(authToken)

                        if usrName:
                            self.VALID_TOKENS.pop(usrName, None)

                        await self.wsSendEncrypted(ws, {"type": "logoutSuccess"})
                        await ws.close()
                        break

                    if await self.checkAuthTokenEncrypted(ws, authToken):
                        reqType = decryptedBody["type"]

                        if reqType in self.webRequests:
                            await self.webRequests[reqType](ws, decryptedBody, authToken, trackerId)
                        else:
                            logging.warning("Unknown request type %s!", reqType)
                            await self.wsSendEncrypted(ws, {"type": "unknownRequest"}, trackerId)
                    else:
                        break
        except:
            traceback.print_exc()
        finally:
            self.WS_CLIENTS.remove(ws)

            usrID = getattr(ws, "UID", None)
            if usrID is not None:
                if self.ONLINE_USR_STATUSES.get(usrID, None) is not None:
                    await self.setUsrStatus(usrID, 0)

            await self.leaveVC(ws, None, None, None)

    async def shutdownWs(self, shutdownEvent: asyncio.Event, shutdownEventDone: asyncio.Event):
        shutdownEvent.set()

        for ws in copy.copy(self.WS_CLIENTS):
            try:
                await asyncio.wait_for(ws.close(), 5)

                if ws in self.WS_CLIENTS:
                    self.WS_CLIENTS.remove(ws)
            except TimeoutError:
                pass
            except:
                logging.warning("Error when disconnecting client ws!", stack_info=True)

        await shutdownEventDone.wait()

        asyncio.get_running_loop().stop()


    async def getAuth(self, connection: ServerConnection, request: Request):
        cookieHeader = request.headers.get("Cookie")

        if cookieHeader:
            parser = cookies.SimpleCookie()
            parser.load(cookieHeader)

            parsedCookies = {key: morsel.value for key, morsel in parser.items()}

            setattr(connection, "authToken", parsedCookies.get("authToken"))

    async def wsListen(self, ipAddrs: list, context: ssl.SSLContext | None, shutdownEvent: asyncio.Event, shutdownEventDone: asyncio.Event):
        servers = []

        for addr in ipAddrs:
            if context is not None:
                servers.append(serve(self.wsHandler, addr, config.WSS_PORT, max_size=(config.MAX_EMBED_SIZE * config.MAX_EMBED_COUNT + config.MAX_MSG_SIZE + config.MAX_WS_MSG_SIZE_MARGIN), ssl=context, process_request=self.getAuth))
                logging.debug("[WS] wss://%s:%i", addr, config.WSS_PORT)
            servers.append(serve(self.wsHandler, addr, config.WS_PORT, max_size=(config.MAX_EMBED_SIZE * config.MAX_EMBED_COUNT + config.MAX_MSG_SIZE + config.MAX_WS_MSG_SIZE_MARGIN), process_request=self.getAuth))
            logging.debug("[WS] ws://%s:%i", addr, config.WS_PORT)

        logging.info("[WS] Websockets running")

        await asyncio.gather(*servers, shutdownEvent.wait())
        logging.info("[WS] Websocket exited")
        shutdownEventDone.set()

    def wsBootstrap(self, loop: asyncio.AbstractEventLoop):
        logging.info("[WS] Websocket Bootstrap")
        asyncio.set_event_loop(loop)
        loop.run_forever()
