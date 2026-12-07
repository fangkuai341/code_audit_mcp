import fs from 'fs'
import {join} from 'path'
//解析github仓库
async function parseGithubUrl(projectRoot){
    try{
        const url=new URL(projectRoot);
  
        if(url.hostname!=='github.com'){
            throw new Error('Invalid github repository URL');
        }
        const parts=url.pathname.split('/').filter(Boolean);
  
        if(parts.length<2){
            throw new Error('Invalid github repository URL');
        }
        const owner=parts[0];
        const repo=parts[1];
        const partsUrl=parts.slice(2)
        const path=partsUrl.length>0?partsUrl.join('/'):'';
        return {owner,repo,path};
    }catch(error){
        throw new Error(`Failed to parse github repository: ${error.message}`);
    }
}
const getPackageJsonUrl = async (githubInfo) => {
    const { owner, repo, path } = githubInfo;

    let ref;
    if (path.startsWith('/tree/')) {
        const pathParts = path.split('/').filter(Boolean);
        ref = `tags/${pathParts[1]}`;
    } else {
        const url = `https://api.github.com/repos/${owner}/${repo}`;
       
        const info = await fetch(url).then(response => response.json());
        ref = `heads/${info.default_branch}`;
    }

    return `https://raw.githubusercontent.com/${owner}/${repo}/${ref}/package.json`;
};
const parseGithubRepo=async (projectRoot)=>{
    const githubInfo=await parseGithubUrl(projectRoot);
    const packageJsonUrl=await getPackageJsonUrl(githubInfo);
    return await fetch(packageJsonUrl).then(response=>response.json());
};

export async function parseProject(projectRoot){
 if(projectRoot.startsWith('http://')||projectRoot.startsWith('https://')){
    return parseGithubRepo(projectRoot);
 }else{
    const packageJson=join(projectRoot,'package.json');
    const json=await fs.promises.readFile(packageJson,'utf8');
    return JSON.parse(json);
 }
}