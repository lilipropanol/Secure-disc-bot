import discord
from discord import app_commands
import base64
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import rsa, padding
from cryptography.fernet import Fernet

# CA setup
ca_private_key = rsa.generate_private_key(public_exponent=65537, key_size=2048)
ca_public_key = ca_private_key.public_key()

group_aes_key = Fernet.generate_key()
user_db = {}

def verify_certificate(user_id):
    if user_id not in user_db:
        return False
    
    data = user_db[user_id]
    pub_bytes = data["pub_key"].public_bytes(
        encoding=serialization.Encoding.PEM,
        format=serialization.PublicFormat.SubjectPublicKeyInfo
    )
    bundle = f"{user_id}".encode() + pub_bytes
    
    try:
        ca_public_key.verify(
            data["sig"],
            bundle,
            padding.PSS(mgf=padding.MGF1(hashes.SHA256()), salt_length=padding.PSS.MAX_LENGTH),
            hashes.SHA256()
        )
        return True
    except Exception:
        return False

# Bot setup
class SecureSocialApp(discord.Client):
    def __init__(self):
        intents = discord.Intents.default()
        intents.message_content = True 
        super().__init__(intents=intents)
        self.tree = app_commands.CommandTree(self)

    async def setup_hook(self):
        self.tree.add_command(decrypt_context_menu)
        await self.tree.sync()

bot = SecureSocialApp()

# Helper to send the AES key wrapped in a user's RSA public key
async def send_wrapped_key(user_id, pub_key):
    enc_key = pub_key.encrypt(
        group_aes_key,
        padding.OAEP(mgf=padding.MGF1(hashes.SHA256()), algorithm=hashes.SHA256(), label=None)
    )
    wrapped = base64.b64encode(enc_key).decode()
    try:
        member = await bot.fetch_user(user_id)
        await member.send(f"Your wrapped group key:\n`{wrapped}`")
    except:
        pass

# Commands

@bot.tree.command(name="register", description="Register and join the secure group")
async def register(interaction: discord.Interaction):
    # Generate RSA keys (would be done locally in production)
    user_pr = rsa.generate_private_key(public_exponent=65537, key_size=2048)
    user_pub = user_pr.public_key()
    
    pub_bytes = user_pub.public_bytes(
        encoding=serialization.Encoding.PEM,
        format=serialization.PublicFormat.SubjectPublicKeyInfo
    )
    bundle = f"{interaction.user.id}".encode() + pub_bytes
    
    # CA signs the user's identity + public key
    sig = ca_private_key.sign(
        bundle,
        padding.PSS(mgf=padding.MGF1(hashes.SHA256()), salt_length=padding.PSS.MAX_LENGTH),
        hashes.SHA256()
    )
    
    user_db[interaction.user.id] = {"pub_key": user_pub, "sig": sig}
    
    # Send the AES group key wrapped in user's RSA public key
    await send_wrapped_key(interaction.user.id, user_pub)
    
    await interaction.channel.send(f"{interaction.user.name} has joined the secure group.")
    await interaction.response.send_message("Registered. Certificate issued and group key sent to your DMs.", ephemeral=True)

@bot.tree.command(name="post", description="Post an encrypted message")
async def post(interaction: discord.Interaction, message: str):
    if not verify_certificate(interaction.user.id):
        return await interaction.response.send_message("You need to register first.", ephemeral=True)

    # In production this encryption happens on the user's device
    cipher = Fernet(group_aes_key)
    ciphertext = cipher.encrypt(message.encode()).decode()
    
    embed = discord.Embed(title="Encrypted post", description=f"`{ciphertext}`", color=0x0099ff)
    embed.set_author(name=interaction.user.display_name, icon_url=interaction.user.display_avatar.url)
    await interaction.response.send_message(embed=embed)

@app_commands.context_menu(name="Decrypt Post")
async def decrypt_context_menu(interaction: discord.Interaction, message: discord.Message):
    if not verify_certificate(interaction.user.id):
        return await interaction.response.send_message("You need to register first.", ephemeral=True)

    try:
        embed = message.embeds[0]
        ciphertext = embed.description.strip("`")
        
        # In production this decryption happens on the user's device
        cipher = Fernet(group_aes_key)
        decrypted = cipher.decrypt(ciphertext.encode()).decode()
        
        result = discord.Embed(title="Decrypted", color=0x2ea44f) 
        result.set_author(name=embed.author.name, icon_url=embed.author.icon_url)
        result.description = decrypted
        await interaction.response.send_message(embed=result, ephemeral=True)
    except:
        await interaction.response.send_message("Couldn't decrypt. Key might have changed.", ephemeral=True)

@bot.tree.command(name="view_certificate", description="View your certificate details")
async def view_cert(interaction: discord.Interaction):
    if interaction.user.id not in user_db:
        return await interaction.response.send_message("Not registered.", ephemeral=True)
    
    data = user_db[interaction.user.id]
    sig_b64 = base64.b64encode(data["sig"]).decode()
    
    embed = discord.Embed(title="Your Certificate", color=0xeeeeee)
    embed.add_field(name="User ID", value=interaction.user.id, inline=False)
    embed.add_field(name="Issuer", value=bot.user.name, inline=False)
    embed.add_field(name="Signature", value=f"```\n{sig_b64[:128]}...\n```", inline=False)
    await interaction.response.send_message(embed=embed, ephemeral=True)

@bot.tree.command(name="leave", description="Leave the secure group")
async def leave(interaction: discord.Interaction):
    global group_aes_key
    
    if interaction.user.id not in user_db:
        return await interaction.response.send_message("Not a member.", ephemeral=True)
    
    name = interaction.user.name
    del user_db[interaction.user.id]
    
    # Rotate key and redistribute to remaining members
    group_aes_key = Fernet.generate_key()
    for uid, data in user_db.items():
        await send_wrapped_key(uid, data["pub_key"])

    await interaction.response.send_message(f"{name} has left. Keys rotated and redistributed.")

@bot.event
async def on_ready():
    print(f'Bot ready: {bot.user.name}')

bot.run("BOT_TOKEN_HERE")